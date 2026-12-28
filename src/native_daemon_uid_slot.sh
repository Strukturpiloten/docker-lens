seal=$(printf '\034')
if [ "$1" != supervised ]; then
    host=$1
    owner_seconds=$2
    legacy=$3
    shift 3

    # Preserve the original scanner's owner timer and environment. Only an
    # eligible multiple spends time on clock agreement and a nested watchdog.
    primary=$(sh -ec "$legacy" dockerd-uid && printf '%s' "$seal")
    primary=${primary%"$seal"}
    printf '%s' "$primary"
    count=${primary%%:*}
    case "$count" in 2|3|4|5|6|7|8) ;; *) exit 0 ;; esac

    IFS=' ' read -r uptime ignored </proc/uptime
    seconds=${uptime%.*}
    fraction=${uptime#*.}
    case "$seconds:$fraction" in *[!0-9:]*|:*|*:) exit 2 ;; esac
    [ "${#fraction}" -eq 2 ] && [ "${#seconds}" -le 10 ] || exit 2
    now=$((seconds * 100 + 1${fraction} - 100))
    elapsed=$((now - host))
    # Leave 250 ms for the guest KILL grace and 250 ms for return/revalidation.
    remaining=$((owner_seconds * 100 - elapsed - 50))
    [ "$elapsed" -ge 0 ] && [ "$remaining" -gt 0 ] || exit 124
    limit=$(printf '%d.%02ds' "$((remaining / 100))" "$((remaining % 100))")
    exec /usr/bin/timeout --signal=TERM --kill-after=0.25s "$limit" \
        /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -ec "$0" "$0" supervised "$@"
fi
shift
# Keep the monitored process alive through timeout's KILL grace if TERM
# interrupts a command substitution whose descendant is still running.
trap '/bin/sleep 1; exit 124' TERM
roster=$1
probe=$2
ticks=$3
generation() {
    # systemd is PID 1 and its start time is at field 22 in both views.
    record=$(/usr/bin/head -c 1025 /proc/1/stat)
    [ "${#record}" -lt 1024 ] || return 1
    case "$record" in '1 (systemd) '*) ;; *) return 1 ;; esac
    set -- ${record#'1 (systemd) '}
    [ "$#" -eq 50 ] || return 1
    case "$1" in R|S|D|T|t|I|P|W) ;; *) return 1 ;; esac
    [ "${20}" = "$ticks" ]
}
generation || exit 0
scan=$(/bin/sh -ec "$roster" dockerd-uid port-observe-v3 && printf '%s' "$seal")
scan=${scan%"$seal"}
printf '%s' "$scan"
nl='
'
case "${scan%%:*}" in 2|3|4|5|6|7|8) ;; *) exit 0 ;; esac
row=${scan%%"$nl"*}
roster_uid=${row#*:}
case "$roster_uid" in ''|*[!0-9]*|0[0-9]*) exit 0 ;; esac
[ "${#roster_uid}" -le 10 ] && [ "$roster_uid" -le 4294967295 ] || exit 0
case "${scan#*"$nl"}" in
    "P3 complete=many incomplete=0 race=0 relation=none lifetime=stable set1="*|\
    "P3 complete=many incomplete=0 race=0 relation=direct lifetime=stable set1="*) ;;
    *) exit 0 ;;
esac
set_summary=${scan##*=}
case "$set_summary" in
    fo-*|so-*|mf-*|mo-*) ;;
    *) exit 0 ;;
esac
case "${set_summary#*-}" in
    "bo......$nl"|"un......$nl"|"mx......$nl"|"na......$nl") ;;
    *) exit 0 ;;
esac
# Host parsing validates the entire P3 roster and numeric listener frame.
joined=$(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/perl -T -e "$probe" \
    debian11-rootless-serving-uid && printf '%s' "$seal")
generation || exit 0
printf '%s' "${joined%"$seal"}"
