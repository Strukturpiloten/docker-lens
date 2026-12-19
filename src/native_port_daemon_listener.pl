use strict;
use warnings;
use Fcntl qw(O_NOFOLLOW :mode);
use Socket qw(AF_UNIX SOCK_STREAM SOL_SOCKET SO_PEERCRED sockaddr_un);

# Diagnostics only. The caller owns the exact guest, 15-second timer and capture.
# Linux amd64/arm64 O_PATH lets us hold the socket node without opening a stream.
my $O_PATH = 010000000;
my $endpoint = '/dockerlens-native/docker.sock';
my $alternate = '/run/user/1000/docker.sock';
my $daemon = '/usr/sbin/dockerd';
my $launcher = '/usr/bin/rootlesskit';
my $phase;

sub need { die "\n" unless $_[0] }

sub bounded {
    my ($file, $limit) = @_;
    my $data = '';
    while (length($data) <= $limit) {
        my $n = sysread($file, $data, $limit + 1 - length($data), length($data));
        need(defined $n);
        return $data if $n == 0;
    }
    die "\n";
}

sub read_record {
    my ($path, $limit) = @_;
    open my $file, '<', $path or die "\n";
    my $data = bounded($file, $limit);
    need($data =~ /\n\z/ && $data !~ /\0/);
    return $data;
}

sub socket_key {
    my (@info) = @_;
    need(@info && S_ISSOCK($info[2]) && $info[4] == 1000);
    return "$info[0]:$info[1]";
}

sub service {
    local $ENV{PATH} = '/usr/bin:/bin';  # Fixed even under Perl taint checks.
    my @command = qw(/usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups
        /usr/bin/env -i LC_ALL=C XDG_RUNTIME_DIR=/run/user/1000
        DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
        /bin/systemctl --user --no-pager --no-ask-password show
        --property=ActiveState --property=SubState --property=InvocationID
        --property=ControlGroup --property=MainPID docker.service);
    open my $file, '-|', @command or die "\n";
    my $data = bounded($file, 2048);
    close $file or die "\n";
    return service_fields($data);
}

sub service_fields {
    my ($data) = @_;
    my %values;
    for my $row (split /\n/, $data) {
        need($row =~ /\A([A-Za-z]+)=([\x20-\x7e]+)\z/ && !exists $values{$1});
        $values{$1} = $2;
    }
    need($data =~ /[^\n]\n\z/ && keys(%values) == 5 &&
        ($values{ActiveState} // '') eq 'active' && ($values{SubState} // '') eq 'running' &&
        ($values{InvocationID} // '') =~ /\A(?!0{32})[0-9a-f]{32}\z/ &&
        ($values{MainPID} // '') =~ /\A[1-9][0-9]{0,9}\z/ && $values{MainPID} <= 2147483647 &&
        ($values{ControlGroup} // '') =~
            m{\A/user\.slice/user-1000\.slice/user\@1000\.service/(?:app\.slice/)?docker\.service\z});
    return @values{qw(MainPID InvocationID ControlGroup)};
}

sub proc_open {
    my ($pid) = @_;
    opendir my $dir, "/proc/$pid" or die "\n";
    return ($dir, '/proc/self/fd/' . fileno($dir));
}

sub process {
    my ($base, $pid, $exe, $comm, $group) = @_;
    my $raw = read_record("$base/stat", 1024);
    need($raw =~ /\A\Q$pid\E \(\Q$comm\E\) [RSDTtIPW] ((?:-?[0-9]+ ){48}-?[0-9]+)\n\z/);
    my $stamp = (split / /, $1)[18];  # starttime is proc stat field 22
    need($stamp =~ /\A[1-9][0-9]{0,19}\z/);
    my $status = read_record("$base/status", 16384);
    my @uid = $status =~ /^Uid:\t(0|[1-9][0-9]{0,9})\t(0|[1-9][0-9]{0,9})\t(0|[1-9][0-9]{0,9})\t(0|[1-9][0-9]{0,9})$/mg;
    my @uid_labels = $status =~ /^Uid:/mg;
    need(@uid_labels == 1 && @uid == 4 && !grep { $_ > 4294967295 } @uid);
    for my $key (qw(Pid Tgid)) {
        my @rows = $status =~ /^\Q$key\E:(.*)$/mg;
        need(@rows == 1 && $rows[0] eq "\t$pid");
    }
    my @exe = stat("$base/exe");
    my @installed = lstat($exe);
    need((readlink("$base/exe") // '') eq $exe && @exe && @installed &&
        S_ISREG($installed[2]) && $installed[4] == 0 && !($installed[2] & 0022) &&
        $exe[0] == $installed[0] && $exe[1] == $installed[1]);
    my $membership = read_record("$base/cgroup", 1024);
    need($membership =~ m{\A0::\Q$group\E(?:/[A-Za-z0-9_\@:-][A-Za-z0-9_.\@:-]*)*\n\z});
    return ("$pid:$stamp:$exe[0]:$exe[1]:$membership", $uid[1]);
}

sub listener_inode {
    my ($base, $path) = @_;
    my @rows = split /\n/, read_record("$base/net/unix", 32768);
    need(shift(@rows) eq 'Num       RefCount Protocol Flags    Type St Inode Path');
    my @listeners;
    for my $row (@rows) {
        my @parts = split / +/, $row, 8;
        next unless @parts == 8 && $parts[7] eq $path;
        # Queued and accepted stream rows also carry the pathname.
        next if $parts[2] eq '00000000' && $parts[3] eq '00000000' &&
            $parts[4] eq '0001' && $parts[5] =~ /\A0[23]\z/;
        need($parts[2] eq '00000000' && $parts[3] eq '00010000' &&
            $parts[4] eq '0001' && $parts[5] eq '01' && $parts[6] =~ /\A[1-9][0-9]{0,19}\z/);
        push @listeners, $parts[6];
    }
    need(@listeners == 1);
    return $listeners[0];
}

sub holds_listener {
    my ($base, $inode) = @_;
    opendir my $dir, "$base/fd" or die "\n";
    my $rows = 0;
    my $owned = 0;
    while (1) {
        $! = 0;
        my $item = readdir($dir);
        if (!defined $item) {
            need(!$!);
            last;
        }
        next if $item eq '.' || $item eq '..';
        need(++$rows <= 512 && $item =~ /\A(?:0|[1-9][0-9]{0,9})\z/);
        my $link = readlink("$base/fd/$item");
        next if !defined($link) && $!{ENOENT}; # Unrelated FD closed.
        need(defined $link);
        $owned = 1 if $link eq "socket:[$inode]";
    }
    closedir $dir or die "\n";
    need($owned);
}

sub connect_peer {
    my ($path) = @_;
    socket my $stream, AF_UNIX, SOCK_STREAM, 0 or die "\n";
    connect($stream, sockaddr_un($path)) or die "\n";
    my $bytes = getsockopt($stream, SOL_SOCKET, SO_PEERCRED);
    need(defined $bytes && length($bytes) == 12);
    my ($pid, $uid) = unpack('iI', $bytes);
    need($pid > 1);
    return ($stream, $pid, $uid);
}

sub daemon_snapshot {
    my ($base, $pid, $group, $node_key, $net) = @_;
    $phase = 'process';
    my ($identity, $uid) = process($base, $pid, $daemon, 'dockerd', $group);
    $phase = 'namespace';
    my $peer_net = readlink("$base/ns/net") // '';
    need($peer_net =~ /\Anet:\[[1-9][0-9]{0,19}\]\z/ && $peer_net ne $net);
    $phase = 'node';
    need(socket_key(lstat("$base/root$endpoint")) eq $node_key);
    $phase = 'listener';
    my $inode = listener_inode($base, $endpoint);
    $phase = 'descriptor';
    holds_listener($base, $inode);
    return ($uid, "$identity:$peer_net:$inode");
}

sub observe {
    $phase = 'scope';
    need(@_ == 1 && ($_[0] eq 'debian11-rootless-post-refusal' ||
        $_[0] eq 'debian11-rootless-serving-uid') &&
        $< == 0 && $> == 0 && read_record('/proc/1/comm', 64) eq "systemd\n");
    $phase = 'node';
    sysopen my $node, $endpoint, $O_PATH | O_NOFOLLOW or die "\n";
    my $node_key = socket_key(stat($node));
    my $alternate_key = socket_key(lstat($alternate));
    need($node_key eq socket_key(lstat($endpoint)) && $node_key ne $alternate_key);
    $phase = 'service';
    my ($main, $invocation, $group) = service();
    $phase = 'launcher';
    my ($launch_dir, $launch_base) = proc_open($main);
    my ($launch_key, $launch_uid) = process($launch_base, $main, $launcher, 'rootlesskit', $group);
    need($launch_uid == 1000);
    $phase = 'namespace';
    my $net = readlink('/proc/self/ns/net') // '';
    need($net =~ /\Anet:\[[1-9][0-9]{0,19}\]\z/);
    $phase = 'connect';
    my ($stream, $pid, $listen_uid) = connect_peer('/proc/self/fd/' . fileno($node));
    $phase = 'process';
    need($pid != $main);
    my ($daemon_dir, $daemon_base) = proc_open($pid);
    my ($uid, $before) = daemon_snapshot($daemon_base, $pid, $group, $node_key, $net);
    $phase = 'service';
    my ($now_main, $now_invocation, $now_group) = service();
    $phase = 'changed';
    need($main eq $now_main && $invocation eq $now_invocation && $group eq $now_group);
    $phase = 'launcher';
    my ($now_key, $now_launch_uid) = process($launch_base, $main, $launcher, 'rootlesskit', $group);
    my ($now_uid, $after) = daemon_snapshot($daemon_base, $pid, $group, $node_key, $net);
    $phase = 'changed';
    need($before eq $after && $uid == $now_uid && $launch_key eq $now_key &&
        $launch_uid == $now_launch_uid && socket_key(lstat($endpoint)) eq $node_key &&
        socket_key(lstat($alternate)) eq $alternate_key && close($stream));
    $phase = 'uid';
    need($uid == 1000 && $uid == $listen_uid);
    return ($uid, $node_key);
}

unless (caller) {
    close STDERR;
    my @observed = eval { observe(@ARGV) };
    if (@observed && $ARGV[0] eq 'debian11-rootless-serving-uid') {
        print 'DLPORT-LISTENER2 joined ', join(' ', @observed), "\n";
    } else {
        print 'DLPORT-LISTENER1 ', (@observed ? 'joined' : $phase), "\n";
    }
}
1;
