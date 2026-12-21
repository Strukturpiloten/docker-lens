#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)

prepare_exact_native_test() {
if [[ $# != 2 || ! $1 =~ ^[a-z_]+$ || ! $2 =~ ^[a-z_]+$ ]]; then
  echo "usage: $0 <integration-test-target> <exact-ignored-test-name>" >&2
  exit 2
fi
target=$1
test_name=$2
if [[ $target == native_logging && $test_name != live_logging_matches_engine ]]; then
  echo "unsupported required native logging test" >&2
  exit 2
fi
if [[ $target == native_capabilities && $test_name != live_named_capabilities_match_engine ]]; then
  echo "unsupported required native named capabilities test" >&2
  exit 1
fi
if [[ $target == native_memory && $test_name != live_memory_limits_and_effects_match_engine ]]; then
  echo "unsupported required native memory test" >&2
  exit 2
fi
if [[ $target == native_device_mapping && $test_name != live_device_mapping_matches_engine ]]; then
  echo "unsupported required native device mapping test" >&2
  exit 2
fi
if [[ $target == native_nofile && $test_name != live_nofile_limits_and_effects_match_engine ]]; then
  echo "unsupported required native nofile test" >&2
  exit 2
fi
if [[ $target == native_target || $target == native_volume || $target == native_network || $target == native_volume_label || $target == native_identity || $target == native_port || $target == native_health_metadata || $target == native_network_attachment || $target == native_bind_relabel || $target == native_external_network || $target == native_stop_signal || $target == native_lifecycle || $target == native_runtime_filesystem || $target == native_tmpfs_effect || $target == native_health_start_interval_boundary || $target == native_lifecycle_default_effect || $target == native_hostname || $target == native_command_clear || $target == native_shm_size || $target == native_supplementary_groups || $target == native_kernel_settings || $target == native_pids || $target == native_nofile || $target == native_device_mapping || $target == native_memory || $target == native_capabilities || $target == native_logging ]]; then
  # Native target tests need crate-private, test-only capability claims.
  # It is a library unit test; no public constructor is exposed for the harness.
  cargo_target=(--lib)
  selected="${target}_tests::$test_name"
  if [[ $target == native_stop_signal ]]; then
    selected="native_health_metadata_tests::stop_signal::$test_name"
  elif [[ $target == native_lifecycle ]]; then
    selected="native_health_metadata_tests::lifecycle::$test_name"
  elif [[ $target == native_runtime_filesystem ]]; then
    selected="native_health_metadata_tests::lifecycle::runtime_filesystem::$test_name"
  elif [[ $target == native_tmpfs_effect ]]; then
    selected="native_health_metadata_tests::lifecycle::tmpfs_effect::$test_name"
  elif [[ $target == native_health_start_interval_boundary ]]; then
    selected="native_health_metadata_tests::lifecycle::health_start_interval_boundary::$test_name"
  elif [[ $target == native_lifecycle_default_effect ]]; then
    selected="native_health_metadata_tests::lifecycle::default_effect::$test_name"
  elif [[ $target == native_hostname ]]; then
    selected="native_health_metadata_tests::lifecycle::hostname::$test_name"
  elif [[ $target == native_command_clear ]]; then
    selected="native_health_metadata_tests::command_clear::$test_name"
  elif [[ $target == native_shm_size ]]; then
    selected="native_health_metadata_tests::lifecycle::shm_size::$test_name"
  elif [[ $target == native_supplementary_groups ]]; then
    selected="native_health_metadata_tests::lifecycle::supplementary_groups::$test_name"
  elif [[ $target == native_kernel_settings ]]; then
    selected="native_health_metadata_tests::lifecycle::kernel_settings::$test_name"
  elif [[ $target == native_pids ]]; then
    selected="native_health_metadata_tests::lifecycle::pids::$test_name"
  elif [[ $target == native_capabilities ]]; then
    selected="native_health_metadata_tests::lifecycle::capabilities::$test_name"
  elif [[ $target == native_logging ]]; then
    selected="native_health_metadata_tests::lifecycle::logging::$test_name"
  elif [[ $target == native_memory ]]; then
    selected="native_health_metadata_tests::lifecycle::memory::$test_name"
  elif [[ $target == native_device_mapping ]]; then
    selected="native_health_metadata_tests::lifecycle::device_mapping::$test_name"
  elif [[ $target == native_nofile ]]; then
    selected="native_health_metadata_tests::lifecycle::nofile::$test_name"
  fi
else
  cargo_target=(--test "$target")
  selected=$test_name
fi

# libtest returns success for zero selected tests. Check the ignored-only list
# first, then require exactly one executed success in the final summary.
exact_pids=0
exact_nofile=0
exact_device_mapping=0
exact_memory=0
exact_capabilities=0
exact_logging=0
exact_command_clear=0
exact_shm_size=0
exact_supplementary=0
exact_kernel_start=0
exact_hostname=0
exact_network_rich=0
exact_health_context=0
capture_directory=
if [[ $target == native_hostname && $test_name == live_hostname_matches_engine ]]; then
  exact_hostname=1
fi
if [[ $target == native_memory ]]; then exact_memory=1; fi
if [[ $target == native_capabilities ]]; then exact_capabilities=1; fi
if [[ $target == native_logging ]]; then exact_logging=1; fi
if [[ $target == native_command_clear && $test_name == live_command_clear_matches_engine ]]; then
  exact_command_clear=1
fi
if [[ $target == native_shm_size && $test_name == live_shm_size_effects_match_engine ]]; then
  exact_shm_size=1
fi
if [[ $target == native_network && $test_name == live_network_render_matches_engine ]]; then
  exact_network_rich=1
fi
if [[ $target == native_health_metadata && $test_name == live_health_metadata_matches_engine &&
      ${NATIVE_LANE:-} == debian11-rootless ]]; then
  exact_health_context=1
fi
if [[ $target == native_device_mapping ]]; then exact_device_mapping=1; fi
if [[ $target == native_pids && $test_name == live_pids_limits_and_effects_match_engine ]]; then
  exact_pids=1
fi
if [[ $target == native_nofile ]]; then exact_nofile=1; fi
if [[ $target == native_supplementary_groups ]]; then exact_supplementary=1; fi
if [[ $target == native_kernel_settings && $test_name == live_kernel_settings_match_engine ]]; then exact_kernel_start=1; fi
if (( exact_pids || exact_nofile || exact_device_mapping || exact_memory || exact_capabilities || exact_logging || exact_command_clear || exact_hostname || exact_network_rich || exact_shm_size || exact_supplementary || exact_kernel_start || exact_health_context )) ||
   [[ $target == native_target && $test_name == live_target_render_matches_engine ]]; then
  capture_directory=$(mktemp -d 2>/dev/null) || {
    echo "required native test private capture unavailable" >&2
    exit 1
  }
  remove_native_capture() {
    if [[ -z $capture_directory ]]; then return 0; fi
    local held_directory=$capture_directory
    capture_directory=
    if ! rm -rf -- "$held_directory" >/dev/null 2>&1; then
      echo "required native test private capture cleanup unavailable" >&2
      return 1
    fi
  }
  cleanup_native_capture() {
    local status=$?
    trap - EXIT
    if ! remove_native_capture; then
      if (( status == 0 )); then status=1; fi
    fi
    exit "$status"
  }
  trap cleanup_native_capture EXIT
fi
}

capture_native_raw() {
  # Keep at most 1 MiB plus one overflow byte, but drain to EOF so capture
  # overflow cannot replace the original Cargo status with a broken pipe.
  python3 -I -c '
import os, sys
failed, size = False, 0
try:
    descriptor = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    output = os.fdopen(descriptor, "wb")
except OSError:
    failed, output = True, None
try:
    while part := sys.stdin.buffer.read(65536):
        if output is not None and size < 1048577:
            retained = part[:1048577 - size]
            try:
                output.write(retained)
            except OSError:
                failed = True
            size += len(retained)
    if output is not None:
        try:
            output.close()
        except OSError:
            failed = True
except OSError:
    failed = True
sys.exit(1 if failed else 2 if size > 1048576 else 0)
' "$1" 2>/dev/null
}

materialize_native_raw() {
  # Validate original bytes before Bash can discard NUL or issue a path-bearing
  # command-substitution warning. Ordinary UTF-8 and ANSI output is unchanged.
  python3 -I -c '
import os, stat, sys
try:
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as capture:
        info = os.fstat(capture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 1048576):
            raise ValueError()
        data = capture.read(1048577)
    if len(data) != info.st_size or b"\0" in data:
        raise ValueError()
    sys.stdout.buffer.write(data)
except (OSError, ValueError):
    sys.exit(1)
' "$1" 2>/dev/null
}

project_shm_refusal() {
  local guard
  # This is the existing Debian rootless fixture identity, used only to scope
  # projection. The harness still owns runtime selection and admission.
  local outer='ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless:v1.0.0@sha256:465a5e81602743dd02e764c056d275ab98239c99daac00c9f6b1c2f727b2a9e4'
  local fixture='docker.io/library/busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e'
  local start='DOCKERLENS_NATIVE_SHM_START: case=one_mib_plus_byte role=rendered status=500 reason=unknown'
  [[ ${NATIVE_LANE:-} == debian11-rootless && ${NATIVE_DAEMON_MODE:-} == rootless &&
    ${NATIVE_API_VERSION:-} == 1.41 && ( ${NATIVE_ENGINE_VERSION:-} == 20.10.5 || ${NATIVE_ENGINE_VERSION:-} == 20.10.5+dfsg1 ) &&
    ${NATIVE_OUTER_IMAGE:-} == "$outer" && ${NATIVE_FIXTURE_IMAGE:-} == "$fixture" &&
    ${NATIVE_DOCKER_PACKAGE:-} == 20.10.5+dfsg1-1+deb11u2 &&
    ${NATIVE_LIFECYCLE_CLEANUP_OWNER:-} == native_conformance_outer_v1 &&
    $shm_start == "$start" ]] || return 0
  guard=$(LC_ALL=C awk '
    /^    assert!\(status == 204, "shm START requires HTTP 204"\);$/ { hits++; line=NR }
    END { if (hits == 1) print line }
  ' "$script_dir/../src/native_shm_size_tests.rs" 2>/dev/null) || return 0
  [[ -n $guard && $panic_site == "DOCKERLENS_NATIVE_PANIC: source=native_shm_size_tests line=$guard column=5" ]] || return 0
  LC_ALL=C awk -v selected="$selected" -v start="$start" -v guard="$guard" '
    BEGIN {
      state="preamble"
      prefix="test " selected " ... "
      context="DOCKERLENS_NATIVE_CHECK: shm_size_context"
      uncertain="DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified"
      handoff="DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"
      start_family="DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL"
      cleanup_family="DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL"
      footer=": test failed, to rerun pass `--lib`"
      escape=sprintf("%c", 27)
      panic="^thread \047" selected "\047( \\([0-9]{1,10}\\))? panicked at src/native_shm_size_tests\\.rs:" guard ":5:$"
    }
    function refuse() { invalid=1; exit }
    index($0, start_family) {
      start_seen++
      if (state == "body" && seed && !started && length($0) <= 128 &&
          ($0 ~ /^DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL: envelope=(oversized|empty|invalid_json|invalid_shape|strict_refusal|blank_message|message_layout|other_text) report=unrecognised$/ ||
           $0 == start_family ": envelope=message_layout report=shim_reexec_eagain" ||
           $0 ~ /^DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL: envelope=message report=(unrecognised|init_spawn|final_pid_eof|final_pid_reset|final_pid_read|mount_shm|mount_other|setup_cgroup|setup_network|setup_shim|oci_start|oci_create)$/)) {
        start_detail=$0; start_detail_line=NR
      }
      if (index($0, start_family) == 1) next
    }
    index($0, cleanup_family) {
      cleanup_seen++
      if (state == "body" && cleanup && length($0) <= 128 &&
          (mode == "captured" || NR == handed + 1) &&
          ($0 ~ /^DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL: phase=(lookup_name|name_ownership|id_ownership|delete|post_delete_id_absence|post_delete_name_absence|readback_id_absence|readback_name_absence)$/ ||
           $0 ~ /^DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL: phase=lookup_name lookup_failure=(stdout_limit|stderr_limit|both_limits|process|http_frame|http_status|json)$/)) {
        cleanup_detail=$0; cleanup_detail_line=NR
      }
      if (index($0, cleanup_family) == 1) next
    }
    /lifecycle_cleanup_unverified|DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP/ {
      if (state != "open" && state != "body") refuse()
      if (state != "open" && (mode != "direct" || !cleanup)) custody_invalid=1
      if ($0 == uncertain && !unverified && !handed) unverified=NR
      else if ($0 == handoff && unverified == NR - 1 && !handed) handed=NR
      else custody_invalid=1
      next
    }
    state == "preamble" {
      if ($0 == "running 1 test") state="open"
      else if ($0 ~ /^[[:space:]]*(running |test |failures:|----|FAILED$|thread .* panicked at )/ ||
               index($0, "DOCKERLENS_NATIVE_CHECK: shm_size_")) refuse()
      next
    }
    $0 == "" { if (state == "body") blank=NR; next }
    state == "open" {
      if ($0 == prefix "FAILED") { mode="captured"; state="capture_heading"; next }
      if ($0 != prefix && $0 != prefix context) refuse()
      mode="direct"; state="body"
      if (unverified) custody_invalid=1
      if ($0 == prefix) next
      $0=context
    }
    state == "capture_heading" {
      if ($0 != "failures:") refuse()
      state="capture_test"; next
    }
    state == "capture_test" {
      if ($0 != "---- " selected " stdout ----") refuse()
      state="body"; next
    }
    state == "body" {
      if (mode == "captured" && $0 == "failures:") { state="roster"; next }
      if (mode == "direct" && $0 == "FAILED") { state="direct_heading"; next }
      if ($0 == context && !in_context && !seed) { in_context=1; next }
      if ($0 == "DOCKERLENS_NATIVE_CHECK: shm_size_seed" && in_context && !seed) { seed=NR; next }
      if ($0 == start && seed && !started) { started=NR; next }
      if ($0 == "DOCKERLENS_NATIVE_CHECK: shm_size_cleanup" && asserted && !cleanup) { cleanup=NR; next }
      if ($0 ~ /^[[:space:]]*thread .* panicked at /) {
        if (!primary && started && (NR == started + 1 || (NR == started + 2 && blank == NR - 1)) && $0 ~ panic)
          primary=NR
        else if (!cleanup || handed > cleanup ||
                 $0 !~ ("^thread \047" selected "\047( \\([0-9]{1,10}\\))? panicked at ")) refuse()
        else cleanup_panic=NR
        next
      }
      if (primary && NR == primary + 1 && $0 == "shm START requires HTTP 204") { asserted=1; next }
      if ($0 ~ /^[[:space:]]*(running |test |failures:|----|FAILED$)/ ||
          index($0, "DOCKERLENS_NATIVE_CHECK: shm_size_") || index($0, "DOCKERLENS_NATIVE_SHM_START")) refuse()
      next
    }
    state == "direct_heading" {
      if ($0 != "failures:") refuse()
      state="direct_roster"; next
    }
    state == "direct_roster" {
      # Uncaptured libtest can print an empty failure-output section.
      state="roster"
      if ($0 == "failures:") next
    }
    state == "roster" {
      if ($0 != "    " selected) refuse()
      state="summary"; next
    }
    state == "summary" {
      if ($0 !~ /^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;( finished in [0-9]+(\.[0-9]+)?s)?$/) refuse()
      state="footer"; next
    }
    state == "footer" {
      if ($0 != "error" footer && $0 != escape "[1m" escape "[91merror" escape "[0m" footer) refuse()
      state="done"; next
    }
    { refuse() }
    END {
      if (invalid || !cleanup || state != "done") exit
      if (start_seen == 1 && start_detail != "" && start_detail_line + 1 == started) print start_detail
      # A phase row ahead of a caught cleanup panic has no cleanup attribution.
      # The selected START remains bound to the original panic.
      if (cleanup_seen == 1 && cleanup_detail != "" && cleanup_detail_line > cleanup_panic &&
          handed && !custody_invalid) print cleanup_detail
    }
  ' <<<"$result" >&2 || true
}

run_exact_native_test() {
prepare_exact_native_test "$@"
local capture_shell_stderr=2
if (( exact_network_rich || exact_hostname || exact_shm_size )); then
  exec {capture_shell_stderr}>/dev/null
fi
# Resolve once in this wrapper, before either independently bounded child. The
# value is local to this process, never accepted from an environment/cache.
timer_status=0
native_gnu_timeout=$("$script_dir/native_gnu_timeout.py" --path 2>/dev/null) || timer_status=$?
if (( timer_status == 0 )); then
  case "$native_gnu_timeout" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) timer_status=2 ;; esac
fi
if (( timer_status != 0 )); then
  echo "failed to list required ignored native test $target::$test_name (exit $timer_status)" >&2
  exit 1
fi
readonly native_gnu_timeout
list_status=0
if [[ -n $capture_directory ]]; then
  set +e
  {
    "$native_gnu_timeout" 180 cargo test --locked "${cargo_target[@]}" -- --ignored --list 2>&1 | capture_native_raw "$capture_directory/list.raw"
    capture_status=("${PIPESTATUS[@]}")
  } 2>&"$capture_shell_stderr"
  set -e
  list_status=${capture_status[0]}
  listing=
  if (( capture_status[1] != 0 )) || ! listing=$(materialize_native_raw "$capture_directory/list.raw"); then
    if (( list_status == 0 )); then list_status=1; fi
  fi
else
  listing=$("$native_gnu_timeout" 180 cargo test --locked "${cargo_target[@]}" -- --ignored --list 2>&1) || list_status=$?
fi
if (( list_status != 0 )); then
  echo "failed to list required ignored native test $target::$test_name (exit $list_status)" >&2
  exit 1
fi
if [[ $(grep -Fxc "$selected: test" <<<"$listing" || true) != 1 ]]; then
  echo "required ignored native test $target::$test_name is absent" >&2
  exit 1
fi
run_status=0
# Bind optional failure diagnostics to this invocation's existing hard timeout.
# The native test reserves its own cleanup and reporting margin before this time.
run_deadline_epoch=$(( $(date +%s) + 180 ))
run_exact_native() {
  if [[ $target == native_target && $test_name == live_target_render_matches_engine ]]; then
    export NATIVE_TARGET_HEALTH_DEADLINE_EPOCH=$run_deadline_epoch
  fi
  if (( exact_pids || exact_supplementary || exact_kernel_start )); then
    # Keep libtest markers, panic hooks and direct owner writes in order in the
    # same bounded private capture. Libtest otherwise buffers only some writes.
    export RUST_TEST_NOCAPTURE=1
  fi
  NATIVE_NETWORK_TEST_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_HEALTH_METADATA_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_STOP_SIGNAL_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_LIFECYCLE_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_RUNTIME_FILESYSTEM_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_TMPFS_EFFECT_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_HEALTH_START_INTERVAL_BOUNDARY_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_LIFECYCLE_DEFAULT_EFFECT_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_HOSTNAME_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_COMMAND_CLEAR_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_SHM_SIZE_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_SUPPLEMENTARY_GROUPS_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_KERNEL_SETTINGS_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_PIDS_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_NOFILE_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_DEVICE_MAPPING_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_MEMORY_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_CAPABILITIES_DEADLINE_EPOCH=$run_deadline_epoch NATIVE_LOGGING_DEADLINE_EPOCH=$run_deadline_epoch "$native_gnu_timeout" 180 cargo test --locked "${cargo_target[@]}" -- --ignored --exact "$selected" 2>&1
}
raw_capture_invalid=0
if [[ -n $capture_directory ]]; then
  set +e
  {
    run_exact_native | capture_native_raw "$capture_directory/run.raw"
    capture_status=("${PIPESTATUS[@]}")
  } 2>&"$capture_shell_stderr"
  set -e
  run_status=${capture_status[0]}
  original_run_status=$run_status
  result=
  if (( capture_status[1] != 0 )) || ! result=$(materialize_native_raw "$capture_directory/run.raw"); then
    raw_capture_invalid=1
    if (( run_status == 0 )); then run_status=1; fi
  fi
else
  result=$(run_exact_native) || run_status=$?
fi
report_exact_native_result
}

# Project and report an already captured result. Use the same raw file and
# original status for every projection before any diagnostic reaches output.
report_exact_native_result() {
# Reject foreign families before any parser rereads the private capture, so
# detail cannot outlive a rejected owner handoff. Keep ordinary measurement and
# Locate and foreign memory records at line start; cleanup, nofile and the
# PIDs cross-checks recognize tokens anywhere.
foreign_family=0
if { (( !exact_memory )) && grep -q '^DOCKERLENS_NATIVE_MEMORY_' <<<"$result"; } ||
   { (( !exact_nofile )) && grep -q 'DOCKERLENS_NATIVE_NOFILE_' <<<"$result"; } ||
   { (( !exact_pids )) && grep -Eq '^DOCKERLENS_NATIVE_PIDS_(MEASUREMENT_REFUSAL|LOCATE)|DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL' <<<"$result"; } ||
   { (( exact_nofile || exact_memory )) && grep -q 'DOCKERLENS_NATIVE_PIDS_' <<<"$result"; }; then
  foreign_family=1
  result=
  if (( run_status == 0 )); then run_status=1; fi
fi
pids_setup_refusal=
if (( exact_pids && !raw_capture_invalid && !foreign_family )); then
  # Validate the original file, not a Bash-normalized string. Only one distinct
  # valid general/detail record may project; identical duplicates deduplicate.
  # Either prefix, even malformed/unpaired, contradicts evidence or success.
  setup_projection_status=0
  pids_setup_refusal=$(python3 -I -c '
import os, re, stat, sys
try:
    descriptor = os.open(sys.argv[2], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as capture:
        info = os.fstat(capture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 1048576):
            raise ValueError()
        data = capture.read(1048577)
    if len(data) != info.st_size or b"\0" in data:
        raise ValueError()
    prefix = b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code="
    lines = data.split(b"\n")
    detail_prefix = b"DOCKERLENS_NATIVE_PIDS_IO:"
    startup_prefix = b"DOCKERLENS_NATIVE_PIDS_START:"
    bind_prefix = b"DOCKERLENS_NATIVE_PIDS_BIND:"
    seen = any(line.startswith((b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL:", detail_prefix, startup_prefix, bind_prefix)) for line in lines)
    positive = any(line == b"DOCKERLENS_NATIVE_CHECK: pids_evidence" or line.startswith(b"test result: ok.") for line in lines)
    if seen and (positive or sys.argv[3] == "0"):
        sys.stdout.buffer.write(prefix + b"unclassified\n")
        sys.exit(3)
    if any(line.startswith(b"DOCKERLENS_NATIVE_PIDS_LOCATE") for line in lines):
        sys.exit(0)
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as registry:
        info = os.fstat(registry.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 704:
            raise ValueError()
        registry_data = registry.read(705)
    if len(registry_data) != info.st_size or not registry_data.endswith(b"\n"):
        raise ValueError()
    codes = registry_data[:-1].split(b"\n")
    if (len(codes) != 32 or codes != sorted(set(codes))
            or any(len(code) > 21 or re.fullmatch(rb"pids-[a-z]+(?:-[a-z]+)*", code) is None for code in codes)):
        raise ValueError()
    allowed = set(codes) | {b"unclassified"}
    candidate, tainted = None, False
    detail, detail_tainted = None, False
    startup, startup_tainted = None, False
    bind, bind_tainted = None, False
    family_conflict = (any(line.startswith(startup_prefix) for line in lines)
                       and any(line.startswith(bind_prefix) for line in lines))
    bind_sites = set(b"w_capture_adopt w_session_init w_request_read w_handler w_request_schema w_context_schema w_labels w_external_debit w_outer_args w_outer_process w_outer_vector w_outer_pidns w_outer_cgroup w_endpoint w_daemon_context w_daemon_bind w_reserve_api w_outer_recheck w_pending_reply w_oc_pre w_oc_host w_oc_guest w_oc_select w_oc_max w_oc_recheck w_db_budget w_db_reserve w_db_endpoint w_db_peer_socket w_db_discovery w_db_peer_bind w_db_peer_check w_db_read_budget w_db_http w_db_http_time w_db_http_proto w_db_http_size w_db_status w_db_json w_db_version w_db_api w_db_recheck".split())
    host_bind_sites = set(b"w_gh_read w_gh_mount w_gh_walk w_gh_leaf w_gh_verify w_gh_root w_gh_nodes w_gv_make w_gv_call w_gv_time w_gv_record w_gv_bind w_gv_ids w_gv_dirs w_gv_files w_gv_type w_gv_cache".split())
    host_bind_exceptions = set(b"unclassified ENOENT EACCES EPERM EMFILE ENFILE ENOMEM ENOSPC EIO EINVAL ESPIPE EINTR other_os declared_unsupported_events".split())
    host_type_details = set(b"o_time o_fds o_opens o_other m_syscall m_guard m_other r_time r_reads r_bytes r_cap r_other d_domain d_domthr d_dominv d_thread d_other cleanup".split())
    startup_sites = set(b"s_imports s_args s_fd0 s_socket_wrap s_root_uid s_root_deadline s_gate_pipe s_block_signals s_source_fork s_par_gate_close s_par_pgroup s_par_pidfd s_par_sockclose s_par_gate_send s_par_gate_done s_mon_handlers s_mon_unmask s_mon_wait s_peer_shape s_peer_cred s_peer_pidfd s_peer_cloexec s_peer_live w_kid_gate_close w_kid_pgroup w_kid_pdeath w_kid_parent w_kid_gate_read w_kid_gate_done w_kid_unmask w_source_peer_eq w_source_budget w_source_init w_locator_init w_source_api w_source_libc w_source_getdents w_source_proc w_source_procfs w_source_readfs w_source_read w_self_stat w_self_status w_self_pidns w_self_userns w_self_cgroupns w_self_timens w_parent_live w_parent_stat w_parent_process w_parent_uid w_parent_cgroup w_parent_time w_parent_link w_anc_load w_anc_uid w_anc_ppid w_anc_sudo w_anc_exe w_anc_recheck w_anc_end w_proc_pidfd w_proc_dir w_proc_fs w_proc_start w_proc_cgroup w_proc_root w_proc_ns w_proc_status w_proc_identity w_proc_check w_proc_timens w_proc_live w_proc_reopen w_proc_fdinfo w_stat_delimiter w_stat_state w_stat_start w_status_fields w_status_pid w_status_tgid w_status_uid w_status_nspid w_status_nstgid w_cgroup_record w_channel_fds w_chan_nonblock w_chan_cloexec w_boot_wait w_boot_recv w_boot_ancillary w_boot_accumulate w_boot_marker w_boot_count w_boot_stat w_boot_dir w_boot_mode w_boot_uid w_boot_cloexec w_ready_budget w_ready_wait w_ready_send w_budget_deadline w_budget_reads w_budget_bytes w_budget_fds w_budget_opens w_budget_output w_peer_shape w_peer_cred w_peer_pidfd w_peer_cloexec w_peer_live".split())
    startup_kinds = set(b"guard no_api import bad_arg denied missing unsupported resource io cancelled other".split())
    for line_index, line in enumerate(lines):
        if line.startswith(b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL:"):
            code = line[len(prefix):] if line.startswith(prefix) else None
            if len(line) > 64 or code not in allowed:
                tainted = True
            elif candidate is None:
                candidate = code
            elif candidate != code:
                tainted = True
        elif line.startswith(detail_prefix):
            if (len(line) > 64 or re.fullmatch(
                    rb"DOCKERLENS_NATIVE_PIDS_IO: phase=(ready|bind|confirm) kind=(reset|not_connected|bad_descriptor|invalid_argument|permission_denied|resource|other|eof)", line) is None):
                detail_tainted = True
            elif detail is None:
                detail = line
            elif detail != line:
                detail_tainted = True
        elif line.startswith(startup_prefix):
            match = re.fullmatch(rb"DOCKERLENS_NATIVE_PIDS_START: s=([a-z_0-9]+) k=([a-z_]+)", line)
            if (len(line) > 63 or match is None or match[1] not in startup_sites
                    or match[2] not in startup_kinds):
                startup_tainted = True
            elif startup is None:
                startup = line
            elif startup != line:
                startup_tainted = True
        elif line.startswith(bind_prefix):
            match = re.fullmatch(rb"DOCKERLENS_NATIVE_PIDS_BIND: s=(w_[a-z_]+)(?: e=([A-Za-z_]+))?(?: d=([a-z_]+))?", line)
            legacy = (match is not None and match[1] in bind_sites and match[2] is None and match[3] is None and len(line) <= 63)
            host = (match is not None and match[1] in host_bind_sites and match[2] in host_bind_exceptions
                    and (match[2] != b"declared_unsupported_events" or match[1] in (b"w_gh_root", b"w_gh_nodes"))
                    and (match[3] is None or (match[1] == b"w_gv_type" and match[2] == b"unclassified" and match[3] in host_type_details))
                    and len(line) <= 71 and line_index < len(lines) - 1)
            if not (legacy or host):
                bind_tainted = True
            elif bind is None:
                bind = line
            elif bind != line:
                bind_tainted = True
    if seen and not tainted and candidate is not None:
        sys.stdout.buffer.write(prefix + candidate + b"\n")
        # Detail is useful only with the same raw stream failure code. It never
        # replaces the general refusal or attributes a privileged helper cause.
        if detail is not None and not detail_tainted:
            eof = detail.endswith(b" kind=eof")
            paired = (candidate == b"pids-eof" and eof) or (candidate == b"pids-read" and not eof)
            if paired:
                sys.stdout.buffer.write(detail + b"\n")
                ready = (detail == b"DOCKERLENS_NATIVE_PIDS_IO: phase=ready kind=eof" if eof else
                         detail == b"DOCKERLENS_NATIVE_PIDS_IO: phase=ready kind=reset")
                if ready and startup is not None and not startup_tainted and not family_conflict:
                    sys.stdout.buffer.write(startup + b"\n")
                bind_pair = (detail == b"DOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=eof" if eof else
                             detail == b"DOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=reset")
                if bind_pair and bind is not None and not bind_tainted and not family_conflict:
                    sys.stdout.buffer.write(bind + b"\n")
except (OSError, ValueError):
    pass
' "$script_dir/../src/native_pids_setup_refusals.txt" "$capture_directory/run.raw" "$original_run_status" 2>/dev/null) || setup_projection_status=$?
  if (( setup_projection_status == 3 )); then
    result=
    if (( run_status == 0 )); then run_status=1; fi
  fi
fi
# Measurement refusals are distinct from constructor/setup observations. Read
# original bytes only for the exact PIDs test; never reflect supplied text.
pids_measurement_refusal=
if (( exact_pids && !raw_capture_invalid && !foreign_family )); then
  measurement_projection_status=0
  pids_measurement_refusal=$(python3 -I -c '
import hashlib, os, re, stat, sys

def retain_measurement(projected):
    # Optional locator evidence cannot erase an independently valid refusal.
    sys.stdout.buffer.write(projected + b"\n")
    sys.exit(0)

def membership_chronology(data, lines, eof, locate, selected, status):
    # The cleanup path reports first, then the measurement EOF and panic.
    # The original RootChannel drop writes its closed detail during unwind.
    if status != "101" or not data.endswith(b"\n") or re.search(rb"[\x00-\x08\x0b-\x1f\x7f]", data):
        return False
    prefix = b"test " + selected + b" ... "
    plain = [line.strip(b" \t") for line in lines]
    families = (b"DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL", b"DOCKERLENS_NATIVE_PIDS_LOCATE",
                b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL", b"DOCKERLENS_NATIVE_PIDS_IO",
                b"DOCKERLENS_NATIVE_PIDS_START", b"DOCKERLENS_NATIVE_PIDS_BIND")
    protocol = [(i, line) for i, line in enumerate(lines) if line.lstrip(b" \t").startswith(families)]
    if ([i for i, _line in protocol] != [eof, locate]
            or any(line != line.lstrip(b" \t") for _i, line in protocol)):
        return False
    run = [i for i, line in enumerate(plain) if line.startswith(b"running ")]
    context = [i for i, line in enumerate(plain) if line in (
        b"DOCKERLENS_NATIVE_CHECK: pids_context", prefix + b"DOCKERLENS_NATIVE_CHECK: pids_context")]
    cleanup = [i for i, line in enumerate(plain) if line == b"DOCKERLENS_NATIVE_CHECK: pids_cleanup"]
    panics = [i for i, line in enumerate(plain) if line.startswith(b"thread ") and b" panicked at" in line]
    tests = [i for i, line in enumerate(plain) if line.startswith(b"test ") and b" ... " in line]
    summaries = [i for i, line in enumerate(plain) if line.startswith(b"test result:")]
    rosters = [i for i, line in enumerate(plain) if line == b"failures:"]
    members = [i for i, line in enumerate(plain) if line == selected]
    if (any(len(indices) != 1 for indices in (run, context, cleanup, panics, tests, summaries, members))
            or len(rosters) != 2 or any(re.fullmatch(rb"---- .* stdout ----", line.strip()) for line in lines)):
        return False
    if any(lines[i] != b"failures:" for i in rosters) or lines[members[0]] != b"    " + selected:
        return False
    serial = lines[context[0]].startswith(prefix)
    if lines[context[0]] != (prefix if serial else b"") + b"DOCKERLENS_NATIVE_CHECK: pids_context" or lines[cleanup[0]] != b"DOCKERLENS_NATIVE_CHECK: pids_cleanup":
        return False
    terminal = [i for i, line in enumerate(lines) if line == (b"FAILED" if serial else prefix + b"FAILED")]
    all_terminal = [i for i, line in enumerate(plain) if re.fullmatch(
        rb"(?:test .+ \.\.\. )?(?:ok|FAILED|ignored(?:, .*)?)", line)]
    if len(terminal) != 1 or all_terminal != terminal or tests != ([context[0]] if serial else terminal):
        return False
    panic, test, summary = panics[0], terminal[0], summaries[0]
    if not test < rosters[0] < rosters[1] < members[0] < summary:
        return False
    if any(lines[rosters[0] + 1:rosters[1]]) or any(lines[rosters[1] + 1:members[0]]) or any(lines[members[0] + 1:summary]):
        return False
    if not run[0] < context[0] < cleanup[0] < eof < panic or not panic + 1 < locate < test < summary:
        return False
    header = rb"thread \x27" + re.escape(selected) + rb"\x27(?: \([0-9]{1,10}\))? panicked at src/native_pids_tests\.rs:5386:13:"
    failure = (rb"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;"
               rb"(?: finished in [0-9]+\.[0-9]+s)?")
    return (lines[run[0]] == b"running 1 test" and not any(lines[eof + 1:panic])
            and re.fullmatch(header, lines[panic]) is not None
            and lines[panic + 1] == b"private native PIDs observation refused"
            and re.fullmatch(failure, lines[summary]) is not None)

try:
    descriptor = os.open(sys.argv[2], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as capture:
        info = os.fstat(capture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 1048576):
            raise ValueError()
        data = capture.read(1048577)
        if len(data) != info.st_size or b"\0" in data:
            raise ValueError()
    prefix = b"DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code="
    family = b"DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL"
    lines = data.split(b"\n")
    observations = [(index, line) for index, line in enumerate(lines) if line.startswith(family)]
    locates = [(index, line) for index, line in enumerate(lines) if line.lstrip(b" \t").startswith(b"DOCKERLENS_NATIVE_PIDS_LOCATE")]
    if not observations and not locates:
        sys.exit(0)
    positive = any(line == b"DOCKERLENS_NATIVE_CHECK: pids_evidence" or line.startswith(b"test result: ok.") for line in lines)
    if sys.argv[3] == "0" or positive:
        sys.stdout.buffer.write(prefix + b"unclassified\n")
        sys.exit(3)
    if not observations:
        sys.exit(0)
    other = (b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL:", b"DOCKERLENS_NATIVE_PIDS_IO:",
             b"DOCKERLENS_NATIVE_PIDS_START:", b"DOCKERLENS_NATIVE_PIDS_BIND:")
    if any(line.startswith(other) for line in lines):
        sys.exit(4)
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as registry:
        info = os.fstat(registry.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or not 0 < info.st_size <= 2262):
            raise ValueError()
        raw = registry.read(2263)
    if len(raw) != info.st_size or hashlib.sha256(raw).hexdigest() != "7e69a1dd044be9883d7bc9c22c1c6e64117435ec602f3b4af7f6ec6fedd54401":
        raise ValueError()
    codes = raw[:-1].split(b"\n")
    if (not raw.endswith(b"\n") or len(codes) != 78 or codes != sorted(set(codes))
            or any(len(code) > 28 or re.fullmatch(rb"pids-[a-z]+(?:-[a-z]+)*", code) is None for code in codes)):
        raise ValueError()
    if len(observations) != 1:
        sys.exit(0)
    index, line = observations[0]
    if index == len(lines) - 1 or not line.startswith(prefix) or len(line) > 320:
        sys.exit(0)
    code, separator, detail = line[len(prefix):].partition(b" ")
    if code not in set(codes) | {b"unclassified"}:
        sys.exit(0)
    projected = prefix + code
    if separator and code == b"pids-eof":
        slots = (b"cli16", b"cli64", b"cli_unlimited", b"rendered16", b"rendered64", b"rendered_unlimited")
        if b"DOCKERLENS_NATIVE_CHECK: pids_cleanup" not in lines[:index]:
            sys.exit(0)
        match = re.fullmatch(rb"caller=(locate_batch|sample|seal_measurements) slot=([a-z0-9_]+) phase=([a-z_]+)", detail)
        if match is None:
            sys.exit(0)
        caller, slot, phase = match.groups()
        if caller == b"sample":
            if (slot not in slots or phase not in (b"before", b"at_limit", b"after_failure", b"control", b"after_release")
                    or phase == b"after_failure" and slot not in (b"cli16", b"rendered16")
                    or phase == b"control" and slot in (b"cli16", b"rendered16")):
                sys.exit(0)
        elif slot != b"none" or phase != b"none":
            sys.exit(0)
        projected += b" caller=" + caller + b" slot=" + slot + b" phase=" + phase
        if locates:
            if caller != b"locate_batch":
                sys.exit(0)
            if len(locates) != 1:
                retain_measurement(projected)
            locate_index, locate_line = locates[0]
            if locate_index == len(lines) - 1 or len(locate_line) > 111:
                retain_measurement(projected)
            stages = (b"input", b"inspect", b"discovery", b"membership", b"distinctness", b"recheck", b"freeze", b"transfer", b"namespace", b"module", b"epoch",
              b"discwalk", b"disccoverage", b"discrecords", b"discmatch", b"discrecheck", b"discrelease",
              b"mleaseentry", b"mrecord", b"mprocbind", b"mstatussame", b"mscope",
              b"mcallback", b"mcallbackpure", b"mselect", b"mfinishstate", b"mfinishroles",
              b"mfinishseen", b"mrollback", b"mprocpid", b"mprocstartvalue",
              b"mpidfdreserve", b"mprocpidfd", b"mpidfdadopt",
              b"mprocdir", b"mprocfs", b"mprocstart", b"mproccgroup", b"mprocwithin",
              b"mprocroot", b"mprocns", b"mprocstatus", b"mprocidentity", b"mproccheck",
              b"mcheckbudget", b"mchecklive", b"mcheckstart", b"mcheckcgroup", b"mcheckstatus",
              b"mcheckreopen", b"mcheckidentity", b"mcheckclose", b"mtimeopen", b"mtimematch",
              b"mtimelive", b"mtimeregister", b"mctimeopen", b"mctimematch", b"mctimeclose",
              b"mnamespaceactive", b"mnamespacedepth", b"mnamespacereserve", b"mnamespaceparent", b"mnamespaceadopt",
              b"mnamespacecycle", b"mnamespaceobjects", b"mnamespacevector", b"mstatdelimiter", b"mstatstate",
              b"mstatstart", b"mcgrouprecord", b"mstatusfields", b"mstatuspid", b"mstatustgid",
              b"mstatusuid", b"mstatusnspid", b"mfdmount", b"mstatusnstgid", b"mprivate",
              b"mambiguous", b"mnomatch", b"mbudgettime", b"mbudgetreads", b"mbudgetbytes",
              b"mbudgetfds", b"mbudgetopens", b"mreadopen", b"mreadfs", b"mreadseek",
              b"mreadsyscall", b"mreadcap", b"mreadclose")
            categories = (b"BindingFailed", b"UnsupportedPeerPidfd", b"PeerExited", b"NamespaceUnreachable", b"NoMatch",
                          b"AmbiguousMatch", b"UnsupportedEventSemantics", b"ConfiguredOuterUnavailable", b"BoundaryRefusal", b"TopologyRefusal", b"unclassified")
            match = re.fullmatch(
                rb"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=([a-z]+) category=([A-Za-z]+)"
                rb"(?: r=([-0-5]) c=([a-z_]+)(?: m=(max|0|[1-9][0-9]{0,18}))?)?", locate_line)
            if match is None:
                retain_measurement(projected)
            stage, category, member_role, member_check, member_maximum = match.groups()
            if stage == b"mprocpidfd":
                categories += (b"PidfdEsrch", b"PidfdEperm", b"PidfdEacces", b"PidfdEbadf",
                               b"PidfdEmfile", b"PidfdEnfile", b"PidfdEnomem", b"PidfdEnosys",
                               b"PidfdEnodev", b"PidfdEinval", b"PidfdEintr", b"PidfdOtherOs")
            if stage not in stages or category not in categories:
                retain_measurement(projected)
            projected += (b" source_stage=" + next(value for value in stages if value == stage)
                          + b" source_category=" + next(value for value in categories if value == category))
            if member_role is not None:
                checks = (b"adopt", b"group", b"descendant", b"leaf", b"pids_read", b"pids_max", b"pids_current",
                          b"controller", b"local_witness", b"coverage_witness")
                if (stage != b"membership" or member_check not in checks
                        or (member_role == b"-") != (member_check == b"adopt")):
                    retain_measurement(projected)
                if member_maximum is not None:
                    if category != b"BoundaryRefusal" or member_check != b"pids_max":
                        retain_measurement(projected)
                    expected = (b"16", b"64", b"max")[int(member_role) % 3]
                    if member_maximum == expected or (member_maximum != b"max" and int(member_maximum) > (1 << 63) - 1):
                        retain_measurement(projected)
                if membership_chronology(data, lines, index, locate_index, sys.argv[4].encode("ascii"), sys.argv[3]):
                    role = b"none" if member_role == b"-" else slots[int(member_role)]
                    projected += b" membership_slot=" + role + b" membership_check=" + member_check
                    if member_maximum is not None:
                        projected += b" membership_maximum=" + member_maximum
    elif separator:
        if code != b"pids-configured-fixture":
            sys.exit(0)
        slots = (b"cli16", b"cli64", b"cli_unlimited", b"rendered16", b"rendered64", b"rendered_unlimited")
        shapes = (b"missing", b"null", b"false", b"true", b"zero", b"minus_one", b"sixteen",
                  b"sixty_four", b"integer", b"number", b"string", b"array", b"object")
        shape = b"(?:" + b"|".join(shapes) + b")"
        match = re.fullmatch(b"slot=(" + b"|".join(slots) + b") checks=([01]{14}) shapes=("
                             + shape + b"(?:," + shape + b"){11}) lengths=([01]{2})", detail)
        if match is None:
            sys.exit(0)
        slot, checks, shape_list, lengths = match.groups()
        if checks == b"11111111111111":
            sys.exit(0)
        observed_shapes = shape_list.split(b",")
        matched = [value == 49 for value in checks]
        sized = [value == 49 for value in lengths]
        # Equality to private strings requires string shape, but that shape
        # cannot establish equality. Created IDs were already canonical.
        string_fields = ((1, 0), (2, 0), (3, 1), (4, 2), (5, 3), (7, 5), (8, 6))
        if (any(matched[check] and observed_shapes[field] != b"string" for check, field in string_fields)
                or matched[2] and not matched[1]):
            sys.exit(0)
        expected_limit = dict(zip(slots, (b"sixteen", b"sixty_four", b"null",
                                          b"sixteen", b"sixty_four", b"null")))[slot]
        fixed_equalities = ((6, 4, b"false"), (10, 8, b"false"),
                            (9, 7, expected_limit), (13, 11, b"zero"))
        if any(matched[check] != (observed_shapes[field] == expected)
               for check, field, expected in fixed_equalities):
            sys.exit(0)
        # Correct array shape/length alone does not establish private contents.
        if any((sized[length] and observed_shapes[field] != b"array")
               or (matched[check] and not sized[length])
               for length, field, check in ((0, 9, 11), (1, 10, 12))):
            sys.exit(0)
        # Reconstruct only fixed enums and bits; the original inspect/argv and
        # every other byte in the private capture remain unprojectable.
        fixed_slot = next(value for value in slots if value == slot)
        fixed_shapes = [next(value for value in shapes if value == token) for token in shape_list.split(b",")]
        fixed_checks = bytes(49 if value == 49 else 48 for value in checks)
        fixed_lengths = bytes(49 if value == 49 else 48 for value in lengths)
        projected += (b" slot=" + fixed_slot + b" checks=" + fixed_checks + b" shapes="
                      + b",".join(fixed_shapes) + b" lengths=" + fixed_lengths)
    elif len(line) > 96:
        sys.exit(0)
    if locates and not (separator and code == b"pids-eof"):
        sys.exit(0)
    sys.stdout.buffer.write(projected + b"\n")
except (OSError, ValueError):
    pass
' "$script_dir/../src/native_pids_measurement_refusals.txt" "$capture_directory/run.raw" "$original_run_status" "$selected" 2>/dev/null) || measurement_projection_status=$?
  if (( measurement_projection_status == 3 )); then
    pids_setup_refusal=
    result=
    if (( run_status == 0 )); then run_status=1; fi
  elif (( measurement_projection_status == 4 )); then
    pids_setup_refusal=
    pids_measurement_refusal=
  fi
fi

# Failure-only nofile caller context; read the existing private capture, never native data.
nofile_failure_context=
if (( exact_nofile && !raw_capture_invalid && !foreign_family )); then
  nofile_projection_status=0
  nofile_failure_context=$(python3 -I -c '
import os, re, stat, sys
try:
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as capture:
        info = os.fstat(capture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1048576):
            raise ValueError()
        data = capture.read(1048577)
    if len(data) != info.st_size or b"\0" in data:
        raise ValueError()
    lines = data.split(b"\n")
    observations = [(index, line) for index, line in enumerate(lines) if b"DOCKERLENS_NATIVE_NOFILE_" in line]
    if not observations:
        sys.exit(0)
    if sys.argv[2] == "0" or any(line.startswith(b"test result: ok.") or line == b"DOCKERLENS_NATIVE_CHECK: nofile_proof" for line in lines):
        sys.exit(3)
    cleanup_indices = [index for index, line in enumerate(lines) if line == b"DOCKERLENS_NATIVE_CHECK: nofile_cleanup"]
    if len(cleanup_indices) != 1 or b"DOCKERLENS_NATIVE_CHECK: nofile_context" not in lines[:cleanup_indices[0]]:
        raise ValueError()
    if any(index <= cleanup_indices[0] for index, _line in observations):
        raise ValueError()
    work, cleanup = None, None
    handoffs = [index for index, line in enumerate(lines) if line == b"DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"]
    for index, line in observations:
        if index == len(lines) - 1 or len(line) > 256:
            raise ValueError()
        match = re.fullmatch(rb"DOCKERLENS_NATIVE_NOFILE_FAILURE: caller_case=(soft64_hard128|soft128_hard128|soft64_hard_unlimited|both_unlimited|all) caller_role=(oracle|rendered|pair|none) caller_operation=([a-z_]+) observed_termination=(exit|signal|unknown) code=([0-9]+|none)(?: observer_(?:site=([a-z]+)|capture=([a-z0-9_]+)))?(?: observer_entry=(unknown))?(?: acquisition_error=([a-z_]+)(?: acquisition_shape=([a-z_]+))?)?", line)
        if match is not None:
            if work is not None or cleanup is not None:
                raise ValueError()
            case, role, operation, termination, code, observer_site, observer_capture, observer_entry, acquisition_error, acquisition_shape = match.groups()
            if observer_entry is not None and operation != b"observe":
                raise ValueError()
            if observer_site is not None and (operation != b"observe" or termination not in (b"exit", b"signal")
                or observer_site not in (b"rootuid", b"rootgid", b"reportwait", b"reportfile", b"reportlink", b"workererror",
                                         b"workerpid", b"workerexe", b"workerargv", b"transcript", b"parentlimits", b"workerlimits")):
                raise ValueError()
            if observer_capture is not None and (operation != b"observe" or termination not in (b"exit", b"signal")
                or observer_capture not in (b"empty", b"oversize", b"nul", b"non_utf8", b"unterminated",
                                            b"marker_absent", b"duplicate_marker", b"malformed_marker")):
                raise ValueError()
            if operation != b"context" and b"DOCKERLENS_NATIVE_CHECK: nofile_effects" not in lines[:cleanup_indices[0]]:
                raise ValueError()
            slot_ops = (b"fresh_name", b"create", b"bind", b"configured_before", b"start", b"configured_started", b"observe", b"witness", b"configured_after", b"refusal_stable", b"slot_accounting")
            if operation in slot_ops:
                if case == b"all" or role not in (b"oracle", b"rendered"):
                    raise ValueError()
            elif operation == b"pair_comparison":
                if case == b"all" or role != b"pair":
                    raise ValueError()
            elif operation == b"capacity_comparison":
                if case != b"all" or role not in (b"oracle", b"rendered"):
                    raise ValueError()
            elif operation in (b"context", b"kernel_comparison", b"daemon_health", b"acquisition"):
                if case != b"all" or role != b"none":
                    raise ValueError()
            else:
                raise ValueError()
            if operation in (b"witness", b"slot_accounting", b"pair_comparison", b"capacity_comparison", b"kernel_comparison", b"acquisition") and termination != b"unknown":
                raise ValueError()
            if acquisition_shape is not None and (acquisition_error != b"shape" or acquisition_shape not in (
                    b"container_identity", b"container_related", b"network_request", b"network_identity", b"network_id",
                    b"duplicate_network_id", b"duplicate_noncanonical_network_id", b"volume_request", b"volume_identity")):
                raise ValueError()
            if acquisition_error is not None:
                stages = (b"DOCKERLENS_NATIVE_CHECK: nofile_context", b"DOCKERLENS_NATIVE_CHECK: nofile_effects",
                          b"DOCKERLENS_NATIVE_CHECK: nofile_capture", b"DOCKERLENS_NATIVE_CHECK: nofile_cleanup")
                if (operation != b"acquisition"
                        or tuple(raw for raw in lines if any(stage in raw for stage in stages)) != stages
                        or acquisition_error not in (b"endpoint", b"cancelled", b"deadline", b"io", b"protocol",
                            b"status", b"version", b"shape", b"selection", b"budget_invalid", b"budget_requests",
                            b"budget_pending_response", b"budget_response_without_request", b"budget_exhausted",
                            b"budget_selected_resources", b"budget_expansions", b"budget_bytes", b"budget_elapsed",
                            b"budget_input", b"budget_invalid_resource_ref", b"budget_incomplete",
                            b"budget_observation_id_exhausted", b"budget_capture_accounting",
                            b"budget_missing_api_version", b"budget_resource_conflict")):
                    raise ValueError()
                # A completed libtest summary follows the work record and any
                # cleanup pair. A bounded failure may arrive without a summary.
                summaries = [(i, raw) for i, raw in enumerate(lines) if raw.startswith(b"test result:")]
                if len(summaries) > 1:
                    raise ValueError()
                if summaries:
                    terminal, summary = summaries[0]
                    if (not observations[-1][0] < terminal < len(lines) - 1 or re.fullmatch(
                            rb"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;"
                            rb"(?: finished in [0-9]+(?:\.[0-9]+)?s)?", summary) is None):
                        raise ValueError()
            work = line
        else:
            match = re.fullmatch(rb"DOCKERLENS_NATIVE_NOFILE_CLEANUP_REFUSAL: reason=(ownership_guard|inner_unverified|panic) first_observed_termination=(exit|signal|unknown) code=([0-9]+|none)(?: first_unverified_phase=(unknown|lookup_name|name_ownership|id_ownership|delete|post_delete_id_absence|post_delete_name_absence|readback_id_absence|readback_name_absence))?(?: lookup_failure=(before_capture|capture_incomplete|stdout_limit|stderr_limit|both_limits|process|http_frame|http_status|json))?", line)
            if match is None or cleanup is not None or len(handoffs) != 1 or not cleanup_indices[0] < handoffs[0] < index:
                raise ValueError()
            reason, termination, code, cleanup_phase, lookup_failure = match.groups()
            if reason == b"ownership_guard" and termination != b"unknown":
                raise ValueError()
            if cleanup_phase not in (None, b"unknown") and reason != b"inner_unverified":
                raise ValueError()
            if lookup_failure is not None and (reason != b"inner_unverified" or cleanup_phase != b"lookup_name"):
                raise ValueError()
            cleanup = line
        if termination == b"unknown":
            if code != b"none":
                raise ValueError()
        elif not code.isdigit() or code.startswith(b"0") or not 1 <= int(code) <= (255 if termination == b"exit" else 64):
            raise ValueError()
    # Terminal teardown requires a complete cleanup refusal. Validate the entire
    # pair before either write: a capture cut after work must not hide cleanup.
    if handoffs and (len(handoffs) != 1 or cleanup is None
                     or any(index <= handoffs[0] for index, _line in observations)):
        raise ValueError()
    # Reconstruct only fully matched finite records; original payload is never printed.
    for line in (work, cleanup):
        if line is not None:
            sys.stdout.buffer.write(line + b"\n")
except (OSError, ValueError):
    pass
' "$capture_directory/run.raw" "$original_run_status" 2>/dev/null) || nofile_projection_status=$?
  if (( nofile_projection_status == 3 )); then
    result=
    if (( run_status == 0 )); then run_status=1; fi
  fi
fi
# Keep memory context failure separate from subsequent cleanup and its status.
memory_context_failure=
if (( exact_memory && !raw_capture_invalid && !foreign_family )) && grep -Fq 'DOCKERLENS_NATIVE_MEMORY_' <<<"$result"; then
  if (( original_run_status == 0 )) || grep -q '^test result: ok\.' <<<"$result"; then
    result=
    if (( run_status == 0 )); then run_status=1; fi
  else
    memory_context_failure=$(python3 -I -c '
import re, sys
lines = sys.stdin.buffer.read(1048577).split(b"\n")
records = [(i, line) for i, line in enumerate(lines) if b"DOCKERLENS_NATIVE_MEMORY_" in line]
context = [i for i, line in enumerate(lines) if line == b"DOCKERLENS_NATIVE_CHECK: memory_context"]
cleanup = [i for i, line in enumerate(lines) if line == b"DOCKERLENS_NATIVE_CHECK: memory_cleanup"]
if not (len(records) == len(context) == len(cleanup) == 1 and context[0] < records[0][0] < cleanup[0]):
    sys.exit(0)
index, line = records[0]
if any(marker in lines for marker in (b"DOCKERLENS_NATIVE_CHECK: memory_effects",
                                     b"DOCKERLENS_NATIVE_CHECK: memory_proof")) or len(line) > 256:
    sys.exit(0)
# A terminal libtest result follows cleanup and any teardown markers. It may
# be absent when the original command times out during cleanup.
summaries = [(i, raw) for i, raw in enumerate(lines) if raw.startswith(b"test result:")]
if len(summaries) > 1:
    sys.exit(0)
terminal = len(lines)
if summaries:
    terminal, summary = summaries[0]
    if (terminal <= cleanup[0] or re.fullmatch(
            rb"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;"
            rb"(?: finished in [0-9]+(?:\.[0-9]+)?s)?", summary) is None):
        sys.exit(0)
last = cleanup[0]
for marker in (
    b"DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified",
    b"DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required",
):
    positions = [i for i, raw in enumerate(lines) if raw == marker]
    if len(positions) > 1 or positions and not last < positions[0] < terminal:
        sys.exit(0)
    if positions:
        last = positions[0]
match = re.fullmatch(
    rb"DOCKERLENS_NATIVE_MEMORY_CONTEXT_FAILURE: operation=(version_get|version_cli|info_get|security_cli|daemon_uid|package|base_image|acquire|facts|borrowed_image|outer_snapshot|reserve|baseline|baseline_report)"
    rb" result=(unobserved|success|nonzero|stream_limit) termination=(exit|signal|unknown) code=(none|0|[1-9][0-9]{0,2})"
    rb" site=(none|bridge_refused|identity|mount|namespaces|outer|swap|node_open|node_values|node_events|node_readback|clock"
    rb"|node_type(?:_(?:unavailable|object|read|domain_threaded|domain_invalid|threaded|other))?)",
    line,
)
if match is None:
    sys.exit(0)
operation, result, termination, code, site = match.groups()
if termination == b"unknown":
    valid = code == b"none" and result == b"unobserved"
elif code == b"none":
    valid = False
elif termination == b"signal":
    valid = 1 <= int(code) <= 64 and result in (b"nonzero", b"stream_limit")
else:
    valid = int(code) <= 255 and (result == b"stream_limit"
        or result == (b"success" if code == b"0" else b"nonzero"))
if operation in (b"acquire", b"facts", b"reserve", b"baseline_report") and result != b"unobserved":
    valid = False
if site != b"none" and (operation != b"baseline" or result != b"nonzero"):
    valid = False
if site == b"bridge_refused" and (termination != b"exit" or code != b"2"):
    valid = False
if valid:
    sys.stdout.buffer.write(line + b"\n")
' <<<"$result" 2>/dev/null) || memory_context_failure=
  fi
fi
# PIDs cleanup is a separate failure after the original owner handoff.
pids_cleanup_refusal=
if (( exact_pids && !raw_capture_invalid && !foreign_family )); then
  cleanup_projection_status=0
  pids_cleanup_refusal=$(python3 -I -c '
import os, re, stat, sys
try:
    descriptor = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as capture:
        info = os.fstat(capture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 1048576):
            raise ValueError()
        data = capture.read(1048577)
    if len(data) != info.st_size or b"\0" in data:
        raise ValueError()
    lines = data.split(b"\n")
    family = b"DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL"
    observations = [(index, line) for index, line in enumerate(lines) if family in line]
    if not observations:
        sys.exit(0)
    if sys.argv[2] == "0" or any(line.startswith(b"test result: ok.") or
                                 line == b"DOCKERLENS_NATIVE_CHECK: pids_evidence" for line in lines):
        sys.exit(3)
    if len(observations) != 1:
        sys.exit(0)
    index, line = observations[0]
    if index == len(lines) - 1 or len(line) > 128:
        sys.exit(0)
    match = re.fullmatch(family + rb": measurement=(complete|incomplete) operation=([a-z_]+) outcome=([a-z_]+)", line)
    if match is None:
        sys.exit(0)
    context = b"DOCKERLENS_NATIVE_CHECK: pids_context"
    cleanup = b"DOCKERLENS_NATIVE_CHECK: pids_cleanup"
    unverified = b"DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified"
    handoff = b"DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"
    markers = (context, cleanup, unverified, handoff)
    if (any(lines.count(marker) != 1 for marker in markers)
            or not lines.index(context) < lines.index(cleanup) < lines.index(unverified) < lines.index(handoff) < index):
        sys.exit(0)
    foreign = (b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL", b"DOCKERLENS_NATIVE_PIDS_IO:",
               b"DOCKERLENS_NATIVE_PIDS_START:", b"DOCKERLENS_NATIVE_PIDS_BIND:")
    if any(line.startswith(foreign) for line in lines):
        sys.exit(0)
    measurement, operation, outcome = match.groups()
    # The measurement parser already validates LocateBatch EOF pairing. A
    # locator fault cannot accompany completed measurement or an unpaired EOF.
    if any(raw.startswith(b"DOCKERLENS_NATIVE_PIDS_LOCATE") for raw in lines):
        paired = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof caller=locate_batch slot=none phase=none"
        if measurement == b"complete" or not (sys.argv[3] == paired or sys.argv[3].startswith(paired + " source_stage=")):
            sys.exit(0)
    refusals = [i for i, raw in enumerate(lines) if raw.startswith(b"DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL")]
    if refusals and (measurement == b"complete" or any(i < index for i in refusals)):
        sys.exit(0)
    if any(raw.startswith(b"test result:") for raw in lines[:index]):
        sys.exit(0)
    allowed = {b"bind_ids": (b"unbound",)}
    for phase in (b"lookup_name", b"name_ownership", b"id_ownership", b"delete",
                  b"post_delete_id_absence", b"post_delete_name_absence",
                  b"readback_id_absence", b"readback_name_absence"):
        allowed[phase] = (b"rejected", b"panic")
    if measurement == b"complete":
        allowed.update({
            b"stop_ownership": (b"rejected", b"panic"),
            b"stop": (b"invalid_reply", b"panic"),
            b"wait": (b"empty", b"nonzero", b"malformed", b"panic"),
            b"stopped_state": (b"rejected", b"panic"),
            b"close_ack": (b"missing", b"eof", b"deadline", b"budget", b"write", b"read",
                           b"invalid", b"sequence", b"unknown"),
            b"close_stream": (b"deadline", b"trailing", b"read"),
            b"close_child": (b"deadline", b"wait", b"diagnostic_unavailable", b"budget", b"signal",
                             b"nonzero", b"unknown", b"diagnostic_overflow", b"diagnostic_present"),
        })
    if outcome not in allowed.get(operation, ()):
        sys.exit(0)
    fixed_operation = next(key for key in allowed if key == operation)
    fixed_outcome = next(value for value in allowed[fixed_operation] if value == outcome)
    fixed_measurement = b"complete" if measurement == b"complete" else b"incomplete"
    sys.stdout.buffer.write(family + b": measurement=" + fixed_measurement
                            + b" operation=" + fixed_operation + b" outcome=" + fixed_outcome + b"\n")
except (OSError, ValueError):
    pass
' "$capture_directory/run.raw" "$original_run_status" "$pids_measurement_refusal" 2>/dev/null) || cleanup_projection_status=$?
  if (( cleanup_projection_status == 3 )); then
    result=
    if (( run_status == 0 )); then run_status=1; fi
  fi
fi
# A missing necessary literal rules out a match on the same bounded string.
# Presence admits nothing: retain the original extraction, locale and last-match
# behavior. Always clear the destination, including inherited environment data.
native_last_marker() {
  local _native_marker_name=$1 _native_marker_literal=$2 _native_marker_pattern=$3
  printf -v "$_native_marker_name" '%s' ''
  if [[ $result == *"$_native_marker_literal"* ]]; then
    printf -v "$_native_marker_name" '%s' "$(grep -Eo "$_native_marker_pattern" <<<"$result" | tail -n 1 || true)"
  fi
}

# Only libtest's numeric summary is safe to print. Test and compiler output can
# contain protected native values, socket payloads, or authored secrets.
native_last_marker summary 'test result: ' '^test result: (ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; [0-9]+ measured; [0-9]+ filtered out;'
# Only constant markers authored by the native tests may pass this boundary.
# Never print arbitrary assertion, compiler, daemon, or captured API output.
native_last_marker marker 'DOCKERLENS_NATIVE_CHECK: ' '^DOCKERLENS_NATIVE_CHECK: (capture_(input|decode|daemon|counts|image|ports|mounts|environment|command|privacy)|acquire_(input|oracle|socket|route|network|decode|mode|settings|replay)|target_(daemon_uid|mode|ports|mounts|settings|traffic(_probe)?|health_(create|start|wait)|shape_(network_attach|rendered_retire|bind_rw|volume_ro(_created|_inspected|_started|_accessible|_write_(zero|one|other))?|restart)|uid_(probe_failed|shape|count)|rootless_uid_zero|rootful_uid_nonzero|start_(uidmap|userns|cgroup|network|mount|storage|runtime|permission|unclassified|timeout|exec))|read_only_(acquire|route|status|decode|daemon|mode|api))$'
native_last_marker source_marker 'DOCKERLENS_NATIVE_CHECK: ' '^DOCKERLENS_NATIVE_CHECK: (source_(fixture_oracles|discovery|narrow_selectors|all_and_resource_roots|multiple_bindings|typed_oracle|network_membership)|membership_cleanup_unverified)$'
if [[ -n $source_marker ]]; then marker=$source_marker; fi
native_last_marker network_marker 'DOCKERLENS_NATIVE_CHECK: network_' '^DOCKERLENS_NATIVE_CHECK: network_(identity|oracle(_((primary|alternate)_(create|inspect|assert)|external_(create|inspect)))?|render|apply|inspect|aliases|traffic|isolation(_(edge_fixture(_exited)?|edge_alias_missing|backend_alias_missing|edge_dns(_(output_limit|cli_(timeout|resolver|lookup|docker|exec|answer_present|unclassified)|answer_(missing|wrong_ip|malformed|inconsistent)|alias_missing|fixture_exited|readiness_exhausted))?|edge_http|local_dns|local_http|collision_dns|collision_http|foreign_route|cleanup_unverified))?|internal_(oracle|render|sidecar|peers|cli_control|control|blocked|cleanup|topology)|external|negative|evidence)$'
if [[ -n $network_marker ]]; then marker=$network_marker; fi
dns_diag_pattern='^DOCKERLENS_NATIVE_DNS_DIAG: peer=(ready|invalid|unavailable) resolver=(unrun|unavailable|embedded_(search|plain)|other_(search|plain)) default_a=(pass|fail|unrun) explicit_a=(pass|fail|unrun) dotted_a=(pass|fail|unrun) name_http=(pass|fail|unrun) ip_http=(pass|fail|unrun) edge_app=(pass|fail|unrun) cleanup=(pass|fail)$'
edge_dns_causal=
if (( exact_network_rich && !raw_capture_invalid && !foreign_family && original_run_status == 101 )) &&
   [[ $result == *'DOCKERLENS_NATIVE_CHECK: network_isolation_edge_dns_'* ]]; then
  # Read the original bounded bytes. Libtest normally prints the FAILED row
  # first and then an owned output block. Its uncaptured form prints it after
  # the panic. Bind either layout to the exact failing assertion.
  edge_dns_causal=$(materialize_native_raw "$capture_directory/run.raw" | python3 -I -c '
import os, re, stat, sys

data = sys.stdin.buffer.read(1048577)
if len(data) > 1048576 or b"\0" in data or not data.endswith(b"\n"):
    sys.exit(0)
lines = data.split(b"\n")
selected = b"native_network_tests::live_network_render_matches_engine"
running = b"running 1 test"
failed = b"test " + selected + b" ... FAILED"
listed = b"    " + selected
capture = b"---- " + selected + b" stdout ----"
stage = b"DOCKERLENS_NATIVE_CHECK: network_isolation_edge_dns"
family = b"DOCKERLENS_NATIVE_DNS_CAUSE"
child_family = b"DOCKERLENS_NATIVE_DNS_CHILD"
stage_rows = [line for line in lines if stage in line]
if (any(lines.count(line) != 1 for line in (running, failed, listed))
        or len(stage_rows) != 2 or stage_rows[0] != stage):
    sys.exit(0)
generic = stage_rows[1]
stage_match = re.fullmatch(
    stage + rb"_(output_limit|cli_(?:timeout|resolver|lookup|docker|exec|answer_present|unclassified)"
    rb"|answer_(?:missing|wrong_ip|malformed|inconsistent)|alias_missing|fixture_exited|readiness_exhausted)",
    generic,
)
if stage_match is None:
    sys.exit(0)
failure_stage = stage_match[1]
summaries = [i for i, line in enumerate(lines) if line.startswith(b"test result:")]
if len(summaries) != 1:
    sys.exit(0)
summary = summaries[0]
if not re.fullmatch(
    rb"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;"
    rb"(?: finished in [0-9]+\.[0-9]+s)?", lines[summary]
):
    sys.exit(0)
panic = next((i for i, line in enumerate(lines)
              if line.lstrip().startswith(b"thread ") and b"panicked at" in line), -1)
if panic < 0 or not re.fullmatch(
    rb"thread \x27" + selected + rb"\x27(?: \([0-9]{1,10}\))? panicked at "
    rb"src/native_network_tests\.rs:[1-9][0-9]{0,5}:5:", lines[panic]
) or lines[panic + 1] != b"edge-side peer must resolve edge-only alias to its inspected IPv4":
    sys.exit(0)
start, failed_at, begin, cause_at, listed_at = map(
    lines.index, (running, failed, stage, generic, listed)
)
if lines.count(capture) == 1:
    within = start < failed_at < lines.index(capture) < begin < cause_at < panic < listed_at
else:
    within = not lines.count(capture) and start < begin < cause_at < panic < failed_at < listed_at
if not within or listed_at >= summary:
    sys.exit(0)

# Keep the original marker even when a later cleanup marker wins the legacy
# last-marker slot. Contradictory new detail cannot erase either observation.
print(generic.decode())

before_summary = lines[:summary]
captures = [capture] if lines.count(capture) == 1 else []
if ([line for line in before_summary if line.lstrip().startswith(b"running ")] != [running]
        or [line for line in before_summary if line.lstrip().startswith(b"test ")] != [failed]
        or [line for line in before_summary if line.lstrip().startswith(b"----")] != captures):
    sys.exit(0)

footer = [line for line in lines[summary + 1:] if line]
cargo_failure = b": test failed, to rerun pass \x60--lib\x60"
if footer and footer not in ([b"error" + cargo_failure],
                             [b"\x1b[1m\x1b[91merror\x1b[0m" + cargo_failure]):
    sys.exit(0)
details = [(i, line) for i, line in enumerate(lines) if family in line]
cause_pattern = family + rb": cause=(guard_missing|guard_error|lookup_unreachable|read_refused|datagram_seen_unverified)"
children = [(i, line) for i, line in enumerate(lines) if child_family in line]
child = None
joined_resolver = False
if children:
    if len(children) != 1 or children[0][0] != cause_at + 1 or children[0][0] >= panic:
        sys.exit(0)
    child = children[0][1]
    observed = re.fullmatch(
        child_family + rb": stage=([a-z_]+) termination=(exit|signal|unknown)"
        rb" status=(0|[1-9][0-9]{0,2}|none) capture=(complete|truncated)"
        rb" phase=(unknown|create|start) class=([a-z_]+)",
        child,
    )
    if observed is None:
        sys.exit(0)
    child_stage, termination, status, capture_state, phase, category = observed.groups()
    code = int(status) if status != b"none" else None
    status_valid = (
        (termination == b"exit" and code is not None and 0 <= code <= 255)
        or (termination == b"signal" and code is not None and 1 <= code <= 64)
        or (termination == b"unknown" and code is None)
    )
    if (child_stage != failure_stage or not status_valid
            or (capture_state == b"truncated") != (failure_stage == b"output_limit")):
        sys.exit(0)
    reserved_exits = {
        42: b"cli_resolver", 124: b"cli_timeout", 125: b"cli_docker",
        126: b"cli_exec", 127: b"cli_exec", 137: b"cli_timeout",
    }
    if capture_state == b"complete":
        reserved = reserved_exits.get(code) if termination == b"exit" else None
        if reserved is not None and failure_stage != reserved:
            sys.exit(0)
        if failure_stage in (b"cli_timeout", b"cli_exec") and failure_stage != reserved:
            sys.exit(0)
        if (termination == b"exit" and code == 0
                and failure_stage not in (b"answer_missing", b"answer_wrong_ip", b"answer_malformed",
                                          b"answer_inconsistent", b"alias_missing")):
            sys.exit(0)

    resolver_causes = {
        b"guard_missing": 42, b"guard_error": 42, b"lookup_unreachable": 1,
        b"read_refused": 1, b"datagram_seen_unverified": 1,
    }
    oci_phases = {b"engine_oci_create": b"create", b"engine_oci_start": b"start"}
    engine_errnos = {b"engine_eagain", b"engine_eacces", b"engine_eperm", b"engine_enospc", b"engine_emfile"}
    docker_causes = {b"docker_exit", b"docker_socket_unreachable",
                     b"engine_container_missing", b"engine_network_endpoint"}
    docker_causes.update(oci_phases, engine_errnos)
    if category not in engine_errnos and phase != oci_phases.get(category, b"unknown"):
        sys.exit(0)
    if category != b"unknown":
        if capture_state != b"complete" or termination != b"exit" or not code:
            sys.exit(0)
        if category in resolver_causes:
            if failure_stage != b"cli_resolver" or code != resolver_causes[category]:
                sys.exit(0)
        elif (category not in docker_causes or failure_stage != b"cli_docker"
              or (category in (b"docker_exit", b"docker_socket_unreachable") and code != 125)):
            sys.exit(0)
    if category in resolver_causes:
        if len(details) == 1:
            index, detail = details[0]
            legacy_cause = re.fullmatch(cause_pattern, detail)
            joined_resolver = (legacy_cause is not None and category == legacy_cause[1]
                               and children[0][0] < index < panic
                               and not any(lines[index + 1:panic]))
        if not joined_resolver:
            # The waited status and capture bound belong to the primary child
            # even when its typed resolver sibling could not be authenticated.
            child = child.rsplit(b" class=", 1)[0] + b" class=unknown"

returns = [(i, line) for i, line in enumerate(lines) if b"DOCKERLENS_NATIVE_DNS_DIAG" in line]
def read_daemon_source():
    # Match the rich network reader: open the physical src directory once,
    # then bind the bounded regular child to its name before and after the read.
    def fingerprint(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    descriptors = []
    limit = 524288
    name = "native_network_tests.rs"
    try:
        directory = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
        descriptors.append(directory)
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            return None
        expected = fingerprint(before)
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        descriptors.append(descriptor)
        if fingerprint(os.fstat(descriptor)) != expected:
            return None
        data = os.read(descriptor, limit + 1)
        if (len(data) == before.st_size
                and fingerprint(os.fstat(descriptor)) == expected
                and fingerprint(os.stat(name, dir_fd=directory, follow_symlinks=False)) == expected
                and os.path.samestat(os.fstat(directory), os.stat(sys.argv[2], follow_symlinks=False))):
            return data
    except OSError:
        return None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return None

def exact_daemon_failure():
    # Keep this scope, source and roster join private to the additional observation.
    if (os.getenv("NATIVE_OUTER_ENGINE"), os.getenv("NATIVE_LANE"),
            os.getenv("NATIVE_DOCKER_PACKAGE")) != ("docker", "debian11-rootless", "20.10.5+dfsg1-1+deb11u2"):
        return False
    headings = [i for i in range(panic + 2, summary) if lines[i] == b"failures:"]
    if not headings or [line for line in lines[headings[0] + 1:summary]
                        if line and line != b"failures:"] != [listed]:
        return False
    data = read_daemon_source()
    if data is None:
        return False
    assertion = re.compile(
        rb"^    assert!\(\n        edge_dns_outcome\.is_ok\(\),\n"
        rb"        \"" + re.escape(lines[panic + 1]) + rb"\"\n    \);$", re.MULTILINE)
    sites = list(assertion.finditer(data))
    if len(sites) != 1:
        return False
    source_line = data.count(b"\n", 0, sites[0].start()) + 1
    return lines[panic].endswith(f":{source_line}:5:".encode())

if joined_resolver and len(returns) == 1:
    returned, diagnostic = returns[0]
    if (children[0][0] < returned and returned + 1 == index
            and re.fullmatch(sys.argv[1].encode(), diagnostic)):
        print(detail.decode())
if child is not None:
    print(child.decode())
    peer_family = b"DOCKERLENS_NATIVE_DNS_PEER"
    peers = [(i, line) for i, line in enumerate(lines) if peer_family in line]
    if len(peers) == len(returns) == 1:
        peer_at, peer = peers[0]
        returned, diagnostic = returns[0]
        observation = re.fullmatch(
            peer_family + rb": dotted_a=(matched_a|mismatched_a|nxdomain|refused|no_server|read_refused"
            rb"|datagram_seen_unverified|unknown)", peer
        )
        if (observation is not None and children[0][0] < peer_at and peer_at + 1 == returned < panic
                and re.fullmatch(sys.argv[1].encode(), diagnostic)
                and diagnostic.startswith(b"DOCKERLENS_NATIVE_DNS_DIAG: peer=ready ")):
            outcome = observation[1]
            passed = b" dotted_a=pass " in diagnostic
            failed_a = b" dotted_a=fail " in diagnostic
            if (passed and outcome == b"matched_a"
                    or failed_a and outcome != b"matched_a"
                    or passed and outcome == b"unknown"):
                print(peer.decode())
                daemon_family = b"DOCKERLENS_NATIVE_DNS_DAEMON"
                transport_family = b"DOCKERLENS_NATIVE_DNS_TRANSPORT"
                journal_family = b"DOCKERLENS_NATIVE_DNS_JOURNAL"
                daemon_rows = [(i, line) for i, line in enumerate(lines) if daemon_family in line]
                transport_rows = [(i, line) for i, line in enumerate(lines) if transport_family in line]
                journal_rows = [(i, line) for i, line in enumerate(lines) if journal_family in line]
                tail = [line for line in lines[returned + 1:panic] if line]
                def exact_peer_detail(rows, pattern):
                    if len(rows) != 1:
                        return
                    at, line = rows[0]
                    if (children[0][0] + 1 == at == peer_at - 1
                            and (not tail or (joined_resolver and tail == [detail]))
                            and re.fullmatch(pattern, line) and exact_daemon_failure()):
                        print(line.decode())
                if failed_a:
                    if outcome == b"read_refused":
                        if not daemon_rows:
                            # A double refusal owns only the journal slot, even
                            # when no journal result or matching cause survives.
                            if category == b"read_refused":
                                if joined_resolver and not transport_rows:
                                    exact_peer_detail(journal_rows, journal_family + rb": peer=diagnostic result="
                                                      rb"(resolver_file|namespace_setup|udp_bind|tcp_bind|redirect_setup"
                                                      rb"|helper_spawn_eagain|helper_exited|startup_error|unobserved"
                                                      rb"|query_deadline|query_failed|reader_refused|bridge_context_missing"
                                                      rb"|bridge_(spawn_failed|wait_failed|deadline|refused|capture_failed|killed|failed))")
                            elif not journal_rows and (joined_resolver or (category not in resolver_causes and not details)):
                                exact_peer_detail(transport_rows, transport_family + rb": peer=diagnostic result="
                                                  rb"(no_udp_listener|direct_a_match|inconclusive)")
                    elif not transport_rows and not journal_rows:
                        exact_peer_detail(daemon_rows, daemon_family + rb": peer=diagnostic startup="
                                          rb"(resolver_file|namespace_setup|udp_bind|tcp_bind|redirect_setup"
                                          rb"|startup_error|unobserved|unavailable)")
' "$dns_diag_pattern" "$script_dir/../src" 2>/dev/null) || edge_dns_causal=
fi
inner_topology_diag=
if [[ $target == native_network && $test_name == live_internal_network_blocks_external_egress &&
      $network_marker == 'DOCKERLENS_NATIVE_CHECK: network_internal_topology' ]]; then
    inner_topology_diag=$(grep -Ex '^DOCKERLENS_NATIVE_INNER_TOPOLOGY: reason=(snapshot_array|snapshot_bounds|network_count|held_count|outer_pools|held_roles|held_ids|native_id|native_name|duplicate_id|duplicate_name|scope|ipam_driver|builtin_pools|bridge_membership|bridge_driver|held_binding|bridge_ipam|ipv4_overlap|retained_set)$' <<<"$result" || true)
    # The original evaluation emits once. Duplicate/conflicting lines are not
    # evidence; never concatenate them or project arbitrary native text.
    if [[ $inner_topology_diag == *$'\n'* ]]; then inner_topology_diag=; fi
fi
native_last_marker volume_marker 'DOCKERLENS_NATIVE_CHECK: volume_' '^DOCKERLENS_NATIVE_CHECK: volume_(missing_precheck|seed|read_only|read_write|persistence|identity|cleanup_unverified)$'
if [[ -n $volume_marker ]]; then marker=$volume_marker; fi
native_last_marker dns_diag 'DOCKERLENS_NATIVE_DNS_DIAG:' "$dns_diag_pattern"
native_last_marker collision_dns_diag 'DOCKERLENS_NATIVE_COLLISION_DNS_DIAG:' '^DOCKERLENS_NATIVE_COLLISION_DNS_DIAG: peer=(backend|edge) category=(output_limit|cli_(timeout|resolver|lookup|docker|exec|answer_present|unclassified)|answer_(missing|wrong_ip|malformed|inconsistent)|alias_missing) exit=(success|lookup|timeout|other) response=(nxdomain|servfail|refused|no_error_no_a|has_expected_a|other)$'
native_last_marker volume_label_marker 'DOCKERLENS_NATIVE_CHECK: volume_labels_' '^DOCKERLENS_NATIVE_CHECK: volume_labels_(create|persistence|ownership|cleanup_unverified)$'
if [[ -n $volume_label_marker ]]; then marker=$volume_label_marker; fi
native_last_marker pids_marker 'DOCKERLENS_NATIVE_CHECK: pids_' '^DOCKERLENS_NATIVE_CHECK: pids_(context|cleanup|evidence)$'
if [[ -n $pids_marker ]]; then marker=$pids_marker; fi
native_last_marker identity_marker 'DOCKERLENS_NATIVE_CHECK: identity_' '^DOCKERLENS_NATIVE_CHECK: identity_(context|oracle|render|cleanup|cleanup_unverified|evidence)$'
if [[ -n $identity_marker ]]; then marker=$identity_marker; fi
health_metadata_marker_pattern='^DOCKERLENS_NATIVE_CHECK: health_metadata_(context|derive|grace_positive|period_zero|inherited_failure|disabled|cleanup|cleanup_unverified|evidence)$'
if (( exact_health_context && run_status != 0 )); then
  # The exact failed invocation cannot have published success evidence.
  health_metadata_marker_pattern=${health_metadata_marker_pattern/|evidence/}
fi
native_last_marker health_metadata_marker 'DOCKERLENS_NATIVE_CHECK: health_metadata_' "$health_metadata_marker_pattern"
if [[ -n $health_metadata_marker ]]; then marker=$health_metadata_marker; fi
stop_signal_causal_marker=
lifecycle_causal_marker=
lifecycle_stage=
lifecycle_handoff=
if [[ $target == native_lifecycle || $target == native_runtime_filesystem || $target == native_tmpfs_effect || $target == native_health_start_interval_boundary || $target == native_lifecycle_default_effect || $target == native_hostname || $target == native_shm_size || $target == native_supplementary_groups || $target == native_kernel_settings || $target == native_pids || $target == native_nofile || $target == native_device_mapping || $target == native_memory || $target == native_capabilities || $target == native_logging ]]; then
  if [[ $target == native_lifecycle ]]; then
    marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: lifecycle_(context|cleanup|cleanup_unverified|evidence)$' <<<"$result" | tail -n 1 || true)
    lifecycle_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: lifecycle_(context|cleanup|cleanup_unverified|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
    lifecycle_stage=$(sed -E '/^DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup(_unverified)?$/q' <<<"$result" | grep -Eo '^DOCKERLENS_NATIVE_LIFECYCLE_STAGE: case=[0-5] stage=(create|stop|early|late)$' | tail -n 1 || true)
  else
    child_cleanup_marker=$(grep -Fx 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' <<<"$result" | tail -n 1 || true)
    if [[ -n $child_cleanup_marker ]]; then marker=$child_cleanup_marker; fi
  fi
  lifecycle_handoff=$(grep -Fx 'DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required' <<<"$result" | tail -n 1 || true)
  if [[ -n $lifecycle_handoff ]] || grep -Fxq 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' <<<"$result"; then
    if (( run_status == 0 )); then run_status=1; fi
  fi
fi
if [[ $target == native_runtime_filesystem ]]; then
  runtime_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: runtime_filesystem_(context|effects|retire|omitted|false|true|cleanup|evidence)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $runtime_marker ]]; then marker=$runtime_marker; fi
  lifecycle_causal_marker=$(awk '/^thread .* panicked at / || /^DOCKERLENS_NATIVE_CHECK: runtime_filesystem_cleanup$/ { exit }
    /^DOCKERLENS_NATIVE_CHECK: runtime_filesystem_(context|effects|retire|omitted|false|true|evidence)$/ { last=$0 }
    END { if (last != "") print last }' <<<"$result")
fi
if [[ $target == native_health_start_interval_boundary ]]; then
  boundary_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: health_start_interval_boundary_(context|configuration|cleanup|evidence)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $boundary_marker ]]; then marker=$boundary_marker; fi
  lifecycle_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: health_start_interval_boundary_(context|configuration|cleanup|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: health_start_interval_boundary_cleanup$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
fi
hostname_child=
if [[ $target == native_hostname ]]; then
  hostname_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: hostname_(context|effects|cleanup|final|evidence)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $hostname_marker && $marker != 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' ]]; then marker=$hostname_marker; fi
  lifecycle_causal_marker=$(awk '/^thread .* panicked at / { exit } /^DOCKERLENS_NATIVE_CHECK: hostname_(context|effects|final|evidence)$/ { last=$0 } END { if (last != "") print last }' <<<"$result")
fi
if (( exact_hostname && !raw_capture_invalid && !foreign_family && original_run_status == 101 )); then
  # The first panic must be the waited-child status guard immediately after
  # the one closed row. No cleanup row, HTTP status or raw child stream is read.
  hostname_child=$(sed -nE \
    -e "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/native_health_metadata_tests\.rs:[1-9][0-9]{0,5}:[1-9][0-9]{0,3}:$/HOSTNAME_CHILD_PANIC/p; t" \
    -e 's/^HOSTNAME_CHILD_PANIC$/HOSTNAME_CHILD_OTHER/; p' <<<"$result" | awk '
      /^DOCKERLENS_NATIVE_CHECK: hostname_/ { phase=$0; candidate=""; next }
      /DOCKERLENS_NATIVE_HOSTNAME_CHILD/ {
        seen++
        candidate=""
        if (panic) next
        if ($0 !~ /^DOCKERLENS_NATIVE_HOSTNAME_CHILD: case=[a-z0-9_]+ role=[a-z]+ op=[a-z_]+ exit=(signal|exit_[1-9][0-9]?[0-9]?)$/)
          next
        if ($5 ~ /^exit=exit_/ && (substr($5, 11) + 0) > 255) next
        if ((phase == "DOCKERLENS_NATIVE_CHECK: hostname_context" &&
              ($0 ~ /case=context role=(image|outer) op=snapshot / ||
               $0 ~ /case=context role=daemon op=context_checks /)) ||
            (phase == "DOCKERLENS_NATIVE_CHECK: hostname_final" &&
              $0 ~ /case=final role=(image|outer) op=snapshot /) ||
            (phase == "DOCKERLENS_NATIVE_CHECK: hostname_effects" &&
              ($0 ~ /case=(omitted|explicit) role=(oracle|rendered) op=(name_absent|create|bind_owner|configured|start|running_before|hostname|running_after) / ||
               $0 ~ /case=(ipv4|ipv6) role=(oracle|rendered) op=(name_absent|create|bind_owner|configured|start|running_before|resolv|hosts|running_after) / ||
               $0 ~ /case=(dns_only|extra_hosts_only) role=rendered op=(name_absent|create|bind_owner|configured|start|running_before|resolv|hosts|running_after) /)))
          candidate=$0
        next
      }
      /^HOSTNAME_CHILD_PANIC$/ || /^thread .* panicked at / {
        if (!panic && $0 == "HOSTNAME_CHILD_PANIC") awaiting=candidate
        panic=1
        next
      }
      {
        if (awaiting != "" && $0 == "original native command must complete successfully") causal=awaiting
        awaiting=""
        if ($0 != "") candidate=""
      }
      END { if (seen == 1 && causal != "") print causal }
    ')
fi
shm_start=
if [[ $target == native_shm_size ]]; then
  shm_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: shm_size_(context|seed|effects|capture|cleanup|proof)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $shm_marker && $marker != 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' ]]; then marker=$shm_marker; fi
  lifecycle_causal_marker=$(awk '/^thread .* panicked at / || /^DOCKERLENS_NATIVE_CHECK: shm_size_cleanup$/ { exit } /^DOCKERLENS_NATIVE_CHECK: shm_size_(context|seed|effects|capture|proof)$/ { last=$0 } END { if (last != "") print last }' <<<"$result")
fi
if (( exact_shm_size && !raw_capture_invalid && !foreign_family && original_run_status == 101 )); then
  shm_start=$(awk '
    index($0, "DOCKERLENS_NATIVE_SHM_START") { seen++ }
    awaiting {
      if ($0 == "shm START requires HTTP 204") causal=candidate
      awaiting=0
    }
    /^thread .* panicked at / {
      if (!panic && seed && candidate != "" &&
          (NR == record_line + 1 || (NR == record_line + 2 && blank_line == NR - 1)) &&
          $0 ~ /^thread \047native_health_metadata_tests::lifecycle::shm_size::live_shm_size_effects_match_engine\047( \([0-9]{1,10}\))? panicked at src\/native_shm_size_tests\.rs:[1-9][0-9]{0,5}:[1-9][0-9]{0,3}:$/)
        awaiting=1
      panic=1
      next
    }
    /^$/ { blank_line=NR }
    /^DOCKERLENS_NATIVE_CHECK: / {
      seed=($0 == "DOCKERLENS_NATIVE_CHECK: shm_size_seed")
      if (seed) seed_count++
      next
    }
    !panic && seed &&
      /^DOCKERLENS_NATIVE_SHM_START: case=(omitted|one_mib|two_mib|one_mib_plus_byte) role=(oracle|rendered) status=[1-5][0-9]{2} reason=(unknown|resource_unavailable|permission_denied|operation_not_permitted|invalid_argument|missing_path|read_only_filesystem|storage_exhausted|allocation_failed)$/ {
      split($4, status, "=")
      if (status[2] == 204 || ($5 != "reason=unknown" && status[2] < 400)) next
      candidate=$0
      record_line=NR
    }
    END { if (seen == 1 && seed_count == 1 && causal != "") print causal }
  ' <<<"$result")
fi
if [[ $target == native_supplementary_groups || $target == native_kernel_settings || $target == native_pids || $target == native_nofile || $target == native_device_mapping || $target == native_memory || $target == native_capabilities || $target == native_logging ]]; then
  family=${target#native_}
  family_marker=$(grep -Eo "^DOCKERLENS_NATIVE_CHECK: ${family}_(context|effects|capture|cleanup|proof)$" <<<"$result" | tail -n 1 || true)
  if [[ -n $family_marker && $marker != 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' ]]; then marker=$family_marker; fi
  lifecycle_causal_marker=$(awk -v family="$family" '/^thread .* panicked at / { exit } $0 == "DOCKERLENS_NATIVE_CHECK: " family "_cleanup" { exit } $0 ~ "^DOCKERLENS_NATIVE_CHECK: " family "_(context|effects|capture|proof)$" { last=$0 } END { if (last != "") print last }' <<<"$result")
fi
supplementary_stage=
if [[ $target == native_supplementary_groups ]] && (( !raw_capture_invalid && !foreign_family )); then
  supplementary_stage=$(python3 -I "$script_dir/native_supplementary_diagnostic.py" "$capture_directory/run.raw" "$selected" "$original_run_status" 2>/dev/null) || supplementary_stage=
fi
kernel_start=
if (( exact_kernel_start && !raw_capture_invalid && !foreign_family )); then
  kernel_start=$(python3 -I "$script_dir/native_kernel_start_diagnostic.py" "$capture_directory/run.raw" "$selected" "$original_run_status" 2>/dev/null) || kernel_start=
fi
stop_signal_stage=
stop_signal_lifecycle=
if [[ $target == native_stop_signal ]]; then
  stop_signal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: stop_signal_(context|term|int|cleanup|cleanup_unverified|evidence)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $stop_signal_marker ]]; then marker=$stop_signal_marker; fi
  stop_signal_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: stop_signal_(context|term|int|cleanup|cleanup_unverified|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: stop_signal_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
  # Retain the last fixed-only operation before the first cleanup, even when a
  # shared/worker-thread panic has no selected-test location. Never copy values.
  stop_signal_stage=$(sed -E '/^DOCKERLENS_NATIVE_CHECK: stop_signal_cleanup(_unverified)?$/q' <<<"$result" | grep -Eo '^DOCKERLENS_NATIVE_STOP_SIGNAL_STAGE: case=(term|int) role=(oracle|rendered) stage=(create|created|start|readiness|running|clock|stop|elapsed|output|inspect|exit|state|causality)$' | tail -n 1 || true)
  # Only a successful observation boundary before cleanup permits a later
  # lifecycle diagnostic. Stop at the first panic, including worker panics.
  stop_signal_lifecycle=$(awk '
    /^thread .* panicked at / { exit }
    !cleanup && /^DOCKERLENS_NATIVE_STOP_SIGNAL_LIFECYCLE: observations_complete$/ { complete=1; last=$0; next }
    /^DOCKERLENS_NATIVE_CHECK: stop_signal_cleanup(_unverified)?$/ { cleanup=1; next }
    complete && cleanup && /^DOCKERLENS_NATIVE_STOP_SIGNAL_LIFECYCLE: (cleanup_verified|borrowed_image|outer_context|publication)$/ { last=$0 }
    END { if (complete && cleanup) print last }
  ' <<<"$result")
fi
native_last_marker network_attachment_marker 'DOCKERLENS_NATIVE_CHECK: network_attachment_' '^DOCKERLENS_NATIVE_CHECK: network_attachment_(context|oracle|rendered|cleanup|cleanup_unverified|evidence)$'
if [[ -n $network_attachment_marker ]]; then marker=$network_attachment_marker; fi
network_attachment_causal_marker=
network_attachment_diagnostics=
network_attachment_transport=
if [[ $target == native_network_attachment ]]; then
  network_attachment_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: network_attachment_(context|oracle|rendered|cleanup|cleanup_unverified|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
  # A first malformed classification or earlier panic cannot be repaired by cleanup output.
  network_attachment_transport='DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=unavailable status=unavailable'
  if [[ $selected == native_network_attachment_tests::live_network_attachments_match_engine ]]; then
    attachment_transport_first=$(awk '
      /^[[:space:]]*thread .* panicked at([[:space:]]|$)/ { exit }
      /^[[:space:]]*DOCKERLENS_NATIVE_TRANSPORT([[:space:]:]|$)/ { print; exit }
    ' <<<"$result")
    if [[ $attachment_transport_first =~ ^DOCKERLENS_NATIVE_TRANSPORT:\ source=native_network_attachment_tests\ phase=(work|cleanup)\ exit=([1-9][0-9]{0,2})$ ]] && (( BASH_REMATCH[2] <= 255 )); then
      network_attachment_transport=$attachment_transport_first
    elif [[ $attachment_transport_first =~ ^DOCKERLENS_NATIVE_TRANSPORT:\ source=native_network_attachment_tests\ phase=(work|cleanup)\ signal=([1-9][0-9]?)$ ]] && (( BASH_REMATCH[2] <= 64 )); then
      network_attachment_transport=$attachment_transport_first
    elif [[ $attachment_transport_first =~ ^DOCKERLENS_NATIVE_TRANSPORT:\ source=native_network_attachment_tests\ phase=(work|cleanup)\ status=unavailable$ ]]; then
      network_attachment_transport=$attachment_transport_first
    fi
  fi
fi
if [[ $target == native_network_attachment && $test_name == live_network_attachments_match_engine ]]; then
  # These are invocation-wide first-failure latches, not progress markers.
  # Validate the whole family before projection: even identical duplicates,
  # unknown tokens or private suffixes invalidate it rather than selecting last.
  network_attachment_diagnostics=$(awk '
    /DOCKERLENS_NATIVE_ATTACHMENT_/ {
      if ($0 ~ /^DOCKERLENS_NATIVE_ATTACHMENT_WORK: role=context stage=(outer_context|engine_version|package|client_version|engine_info|client_info|daemon_mode|acquisition)$/ ||
          $0 ~ /^DOCKERLENS_NATIVE_ATTACHMENT_WORK: role=(oracle|rendered) stage=(request_plan|primary_network_create|secondary_network_create|network_labels|server_create|server_start|primary_readback|secondary_connect|connected_readback|primary_peer_create|primary_peer_start|secondary_peer_create|secondary_peer_start|topology_readback|(primary|secondary)_(peer_ownership|resolver|unique_dns|shared_dns|unique_http|shared_http|direct_http)|final_readback|role_record|outer_readback)$/) {
        work_count++; work=$0
      } else if ($0 ~ /^DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin=(role|terminal|drop) role=(context|oracle|rendered) operation=(outer_ownership|inspect|status|ownership|delete|name_absence|id_absence) slot=(none|primary_network|secondary_network|server|primary_peer|secondary_peer)$/) {
        cleanup_count++; cleanup=$0
      } else invalid=1
    }
    END {
      if (invalid || work_count > 1 || cleanup_count > 1) exit
      if (work_count == 1) print work
      if (cleanup_count == 1) print cleanup
    }
  ' <<<"$result")
fi
network_rich_diagnostics=
if (( exact_network_rich && !raw_capture_invalid && !foreign_family && original_run_status == 101 )) &&
   [[ -z $edge_dns_causal && $result == *'DOCKERLENS_NATIVE_RICH'* ]]; then
  network_rich_diagnostics=$(materialize_native_raw "$capture_directory/run.raw" |
    python3 -I "$script_dir/native_network_rich_diagnostic.py" 2>/dev/null) || network_rich_diagnostics=
fi
native_last_marker bind_relabel_marker 'DOCKERLENS_NATIVE_CHECK: bind_relabel_' '^DOCKERLENS_NATIVE_CHECK: bind_relabel_(context|oracle|rendered|cleanup|cleanup_unverified|evidence)$'
if [[ -n $bind_relabel_marker ]]; then marker=$bind_relabel_marker; fi
bind_relabel_causal_marker=
if [[ $target == native_bind_relabel ]]; then
  bind_relabel_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: bind_relabel_(context|oracle|rendered|cleanup|cleanup_unverified|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: bind_relabel_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
fi
native_last_marker external_network_marker 'DOCKERLENS_NATIVE_CHECK: external_network_' '^DOCKERLENS_NATIVE_CHECK: external_network_(context|oracle|assessment|cleanup|cleanup_unverified|evidence)$'
if [[ -n $external_network_marker ]]; then marker=$external_network_marker; fi
external_network_causal_marker=
if [[ $target == native_external_network ]]; then
  external_network_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: external_network_(context|oracle|assessment|cleanup|cleanup_unverified|evidence)$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: external_network_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
fi
health_metadata_causal_marker=
if [[ $target == native_health_metadata ]]; then
  health_metadata_causal_marker=$(grep -Eo "$health_metadata_marker_pattern" <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: health_metadata_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
fi
native_last_marker port_marker 'DOCKERLENS_NATIVE_CHECK: port_' '^DOCKERLENS_NATIVE_CHECK: (port_(context|cleanup|cleanup_unverified|evidence|ipv4|ipv6|outer_identity|host_curl_preflight|host_bash_preflight)|(port_(fixed_ipv4_oracle|fixed_ipv4_rendered|fixed_ipv6_oracle|fixed_ipv6_rendered|dynamic_ipv6_oracle|dynamic_ipv6_rendered|repeated_dynamic_ipv4_oracle|repeated_dynamic_ipv4_rendered)_(cli_create|cli_inspect|oracle_bindings|oracle_cleanup|oracle_start|cli_http|cli_http_secondary|local_service|http_assert|http_assert_secondary|render|render_body|api_create|api_inspect|rendered_bindings|api_start|dynamic_binding|dynamic_binding_secondary|isolated_http|isolated_assert|udp_assignment|udp_send|udp_receive|udp_assert|tcp6_boundary|negative_recheck|runtime_absence)))$'
if [[ -n $port_marker ]]; then marker=$port_marker; fi
# Port cleanup runs after a caught assertion and can mask its last causal stage.
# Select only the existing closed marker grammar, stopping at the first cleanup.
port_causal_marker=
port_diagnostics=
port_daemon_uid=
if [[ $target == native_port ]]; then
  port_causal_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: (port_(context|cleanup|cleanup_unverified|evidence|ipv4|ipv6|outer_identity|host_curl_preflight|host_bash_preflight)|port_(fixed_ipv4_oracle|fixed_ipv4_rendered|fixed_ipv6_oracle|fixed_ipv6_rendered|dynamic_ipv6_oracle|dynamic_ipv6_rendered|repeated_dynamic_ipv4_oracle|repeated_dynamic_ipv4_rendered)_(cli_create|cli_inspect|oracle_bindings|oracle_cleanup|oracle_start|cli_http|cli_http_secondary|local_service|http_assert|http_assert_secondary|render|render_body|api_create|api_inspect|rendered_bindings|api_start|dynamic_binding|dynamic_binding_secondary|isolated_http|isolated_assert|udp_assignment|udp_send|udp_receive|udp_assert|tcp6_boundary|negative_recheck|runtime_absence))$' <<<"$result" | awk '/^DOCKERLENS_NATIVE_CHECK: port_cleanup(_unverified)?$/ { exit } { last=$0 } END { if (last != "") print last }' || true)
  port_cleanup_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: port_cleanup(_unverified)?$' <<<"$result" | tail -n 1 || true)
  marker=${port_cleanup_marker:-$port_causal_marker}
  # Full-line, finite grammars only. Keep at most one line per family (and one
  # per cleanup attempt); never export native values, messages or suffixes.
  port_patterns=(
    '^DOCKERLENS_NATIVE_API_DIAG: transport=(timeout|other)$'
    '^DOCKERLENS_NATIVE_PORT_API_DIAG: action=(version|info|create|start|inspect_name|inspect_id|delete) phase=probe exit=(curl_timeout|outer_timeout|signal|other)$'
    '^DOCKERLENS_NATIVE_PORT_API_DIAG: action=(version|info|create|start|inspect_name|inspect_id|delete) phase=cleanup exit=(curl_timeout|outer_timeout|signal|other)$'
    '^DOCKERLENS_NATIVE_PORT_START_DIAG: outcome=(observed|skipped|panic) version=(responsive|timeout|other|unknown) object=(responsive|timeout|other|unknown) identity=(same|mismatch|unknown) state=(created|running|restarting|paused|exited|dead|removing|unknown) primary=(zero|one|two|many|unknown) secondary=(zero|one|two|many|unknown) allocation_relation=(same|different|unknown) mutation=(clear|uncertain)$'
    '^DOCKERLENS_NATIVE_API_DIAG: operation=(inspect|create|start) status=(invalid_request|not_found|conflict|server|other)$'
    '^DOCKERLENS_NATIVE_HTTP_DIAG: exit=(timeout|signal|other|success) category=(connection_refused|missing_tool|address_family|invalid_address|no_route|permission|storage_exhausted|invalid_reference|missing_resource|image_storage|unknown|body_mismatch)$'
    '^DOCKERLENS_NATIVE_CLI_DIAG: exit=(timeout|signal|other) stderr=(connection_refused|missing_tool|address_family|invalid_address|no_route|permission|storage_exhausted|invalid_reference|missing_resource|image_storage|unknown)$'
    '^DOCKERLENS_NATIVE_NAMESPACE_DIAG: category=(input|inspect|identity|changed|process|missing_tool|probe)$'
    '^DOCKERLENS_NATIVE_IPV6_DIAG: local_service=(pass|fail) inner_all=(enabled|disabled|unavailable) inner_lo=(enabled|disabled|unavailable) outer_tcp6=(available|tcp6_unavailable|bind_unavailable|loopback_unavailable|probe_failed) curl_exit=(0|6|7|22|28|35|52|56|60|124|137|other)$'
    '^DOCKERLENS_NATIVE_IPV6_BOUNDARY_DIAG: result=(refused|connected|timeout|other|malformed)$'
    '^DOCKERLENS_NATIVE_ISOLATION_DIAG: result=(refused|connected|timeout|other)$'
    '^DOCKERLENS_NATIVE_PORT_BINDINGS_DIAG: key=(missing|null|array|other) count=(zero|one|two|many) ipv4=(zero|one|two|many) ipv6=(zero|one|two|many) other=(zero|one|two|many) v4_port=(absent|empty|zero|nonzero|malformed|multiple) v6_port=(absent|empty|zero|nonzero|malformed|multiple)$'
    '^DOCKERLENS_NATIVE_PORT_CLEANUP_DIAG: attempt=primary outcome=(pass|fail|panic) reserve=(exhausted|low|reserved) mutation=(clear|uncertain)$'
    '^DOCKERLENS_NATIVE_PORT_CLEANUP_DIAG: attempt=drop outcome=(pass|fail|panic) reserve=(exhausted|low|reserved) mutation=(clear|uncertain)$'
  )
  for port_pattern in "${port_patterns[@]}"; do
    if [[ $port_pattern == '^DOCKERLENS_NATIVE_API_DIAG: transport=(timeout|other)$' || $port_pattern == '^DOCKERLENS_NATIVE_PORT_API_DIAG:'* ]]; then
      # Later cleanup transport failures must not replace the original failure.
      port_diagnostic=$(grep -Eo "$port_pattern" <<<"$result" | sed -n '1p' || true)
    else
      port_diagnostic=$(grep -Eo "$port_pattern" <<<"$result" | tail -n 1 || true)
    fi
    if [[ -n $port_diagnostic ]]; then port_diagnostics+="$port_diagnostic"$'\n'; fi
  done
  if [[ $test_name == live_port_publications_match_engine ]] && (( run_status == 101 && !foreign_family )); then
    # Join the sole failed test's first work panic to its current UID guard.
    # Refusal of this detail leaves the original failure and cleanup visible.
    port_daemon_uid=$(LC_ALL=C awk -v selected="$selected" '
      BEGIN {
        result = "test " selected " ... "
        panic_header = "^thread \047" selected "\047( \\([0-9]+\\))? panicked at src/native_port_tests\\.rs:[1-9][0-9]*:[1-9][0-9]*:$"
        header = "---- " selected " stdout ----"
      }
      /^[[:space:]]*running / { if (++runs != 1 || $0 != "running 1 test") invalid=1; running=NR; next }
      /^[[:space:]]*test .* \.\.\. / {
        if (++tests != 1 || index($0, result) != 1) { invalid=1; next }
        if ($0 == result "FAILED") { failed=NR; next }
        serial=NR
        $0=substr($0, length(result)+1)
      }
      /^FAILED$/ { if (!serial || failed) invalid=1; failed=NR; next }
      /^failures:$/ { if (++headings <= 2) heading[headings]=NR; next }
      /^[[:space:]]*---- / { if (++captures != 1 || $0 != header) invalid=1; capture=NR; next }
      /^[[:space:]]*test result:/ {
        if (++summaries != 1 || $0 !~ /^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;( finished in [0-9]+\.[0-9]+s)?$/) invalid=1
        summary=NR
        next
      }
      headings == 2 && !summary && NF {
        if ($0 != "    " selected || roster) invalid=1
        roster=NR
      }
      /^DOCKERLENS_NATIVE_CHECK: port_/ && !first_panic {
        phase=$0
        phase_line=NR
        if ($0 ~ /^DOCKERLENS_NATIVE_CHECK: port_cleanup(_unverified)?$/) cleaned=1
      }
      /DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG/ {
        seen++
        if (eligible && NR == first_panic+1 && length($0) <= 192)
          detail=$0
      }
      /DOCKERLENS_NATIVE_PORT_COUNTED_SET_DIAG/ {
        counted_seen++
        if (eligible && NR == first_panic+2 && length($0) <= 128) {
          counted=$0
          counted_line=NR
        }
      }
      /^[[:space:]]*thread .* panicked at/ && !first_panic {
        first_panic=NR
        eligible=(!cleaned && $0 ~ panic_header && phase == "DOCKERLENS_NATIVE_CHECK: port_outer_identity")
        if (eligible) {
          location=$0
          sub(/^.*\.rs:/, "", location)
        }
      }
      END {
        if (invalid || runs != 1 || tests != 1 || headings != 2 || summaries != 1 ||
            seen != 1 || detail == "" || !(running < failed && failed < heading[1] &&
              heading[1] < heading[2] && heading[2] < roster && roster < summary)) exit
        limit = capture ? heading[2] : failed
        if ((!capture && running < phase_line && first_panic+1 < limit) ||
            (capture && heading[1] < capture && capture < phase_line && first_panic+1 < limit)) {
          print location "\n" detail
          if (counted_seen == 1 && counted != "" && counted_line < limit)
            print counted
        }
      }
    ' <<<"$result" | python3 -I "$script_dir/native-port-daemon-uid-site.py" --counted-set 2>/dev/null) || port_daemon_uid=
  fi
fi
native_last_marker reason_marker 'DOCKERLENS_NATIVE_CHECK: target_start_reason_' '^DOCKERLENS_NATIVE_CHECK: target_start_reason_(operation_not_permitted|permission_denied|invalid_argument|read_only_filesystem|not_found|timeout|unclassified)$'
native_last_marker error_category 'DOCKERLENS_NATIVE_ERROR: ' '^DOCKERLENS_NATIVE_ERROR: (endpoint|cancelled|deadline|io|protocol|status|version|shape|budget)$'
native_last_marker selection_error 'DOCKERLENS_NATIVE_ERROR: selection' '^DOCKERLENS_NATIVE_ERROR: selection$'
if [[ -n $selection_error ]]; then error_category=$selection_error; fi
native_last_marker network_cli_diag 'DOCKERLENS_NATIVE_NETWORK_CLI_DIAG:' '^DOCKERLENS_NATIVE_NETWORK_CLI_DIAG: exit=(timeout|other) category=(bridge_filter|icc_configuration|firewall_disabled|firewall|permission|address_pool|invalid_label|invalid_option|unknown)$'
native_last_marker wget_diag 'DOCKERLENS_NATIVE_WGET_DIAG:' '^DOCKERLENS_NATIVE_WGET_DIAG: category=(connection_refused|no_route|timeout|http_error|unknown)$'
native_last_marker control_subnet_diag 'DOCKERLENS_NATIVE_CONTROL_SUBNET_DIAG:' '^DOCKERLENS_NATIVE_CONTROL_SUBNET_DIAG: sidecar_on_control_subnet=(true|false|unknown)$'
native_last_marker internal_subnet_diag '_SUBNET_DIAG:' '^(DOCKERLENS_NATIVE_INTERNAL_SUBNET_DIAG: sidecar_on_internal_subnet=(true|false|unknown)|DOCKERLENS_NATIVE_FIXTURE_SUBNET_DIAG: sidecar_on_fixture_subnet=((true|false)|unknown reason=unavailable))$'
native_last_marker default_bridge_subnet_diag 'DOCKERLENS_NATIVE_DEFAULT_BRIDGE_SUBNET_DIAG:' '^DOCKERLENS_NATIVE_DEFAULT_BRIDGE_SUBNET_DIAG: sidecar_on_default_bridge_subnet=((true|false)|unknown reason=(unavailable|budget_exhausted))$'
native_last_marker internal_cleanup 'DOCKERLENS_NATIVE_CLEANUP: internal_proof=' '^DOCKERLENS_NATIVE_CLEANUP: internal_proof=(pass|fail)$'
# A panic's selected test source and numeric location identify an assertion
# without disclosing its message, compared values, or an absolute build path.
panic_site=
command_clear_child=
if (( exact_command_clear && !raw_capture_invalid )); then
  command_marker=$(grep -Eo '^DOCKERLENS_NATIVE_CHECK: command_clear_(context|derive|inherited_cmd_bad_request|cleanup|cleanup_unverified|evidence)$' <<<"$result" | tail -n 1 || true)
  if [[ -n $command_marker ]]; then marker=$command_marker; fi
  lifecycle_causal_marker=$(awk '/^thread .* panicked at / || /^DOCKERLENS_NATIVE_CHECK: command_clear_cleanup(_unverified)?$/ { exit } /^DOCKERLENS_NATIVE_CHECK: command_clear_(context|derive|inherited_cmd_bad_request|evidence)$/ { last=$0 } END { if (last != "") print last }' <<<"$result")
  lifecycle_stage=$(awk '/^thread .* panicked at / || /^DOCKERLENS_NATIVE_CHECK: command_clear_cleanup(_unverified)?$/ { exit } /^DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=(image_defaults|entrypoint_inherit|command_clear|entrypoint_clear|entrypoint_clear_inherited_cmd) role=(oracle|rendered) stage=(create|effect)$/ { last=$0 } END { if (last != "") print last }' <<<"$result")
  if (( !foreign_family && original_run_status == 101 )); then
    # Admit only the original bounded child status for the exact active
    # case/role and its first adjacent shared guard, never a cleanup status.
    command_clear_child=$(sed -nE \
      -e "s/^thread '${selected}'( \\([0-9]{1,10}\\))? panicked at src\/native_health_metadata_tests\\.rs:[1-9][0-9]{0,5}:[1-9][0-9]{0,3}:$/COMMAND_CLEAR_CHILD_PANIC/p; t" \
      -e 's/^COMMAND_CLEAR_CHILD_PANIC$/COMMAND_CLEAR_CHILD_OTHER/; p' <<<"$result" | awk '
        {
          if (awaiting != "" && $0 == "original native command must complete successfully") causal=awaiting
          awaiting=""
        }
        /^DOCKERLENS_NATIVE_CHECK: command_clear_/ { stage=""; candidate=""; next }
        /^DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE:/ {
          stage=""; candidate=""
          if ($0 ~ /^DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=(image_defaults|entrypoint_inherit|command_clear|entrypoint_clear|entrypoint_clear_inherited_cmd) role=(oracle|rendered) stage=(create|effect)$/) {
            active_case=$2; active_role=$3; stage=$4
          }
          next
        }
        /DOCKERLENS_NATIVE_COMMAND_CLEAR_CHILD/ {
          seen++; candidate=""
          if (panic || $2 != active_case || $3 != active_role) next
          if ($0 !~ /^DOCKERLENS_NATIVE_COMMAND_CLEAR_CHILD: case=[a-z_]+ role=[a-z]+ op=[a-z_]+ exit=(signal|exit_[1-9][0-9]?[0-9]?)$/)
            next
          if ($5 ~ /^exit=exit_/ && (substr($5, 11) + 0) > 255) next
          if ((stage == "stage=create" && $4 ~ /^op=(name_absent|create|bind_owner|configured|start)$/) ||
              (stage == "stage=effect" && $4 ~ /^op=(marker|argv|running_after)$/))
            candidate=$0
          next
        }
        /^COMMAND_CLEAR_CHILD_PANIC$/ || /^thread .* panicked at / {
          if (!panic && $0 == "COMMAND_CLEAR_CHILD_PANIC") awaiting=candidate
          panic=1
          next
        }
        $0 != "" { candidate="" }
        END { if (seen == 1 && causal != "") print causal }
      ')
  fi
  if grep -Eq '^DOCKERLENS_NATIVE_CHECK: command_clear_cleanup_unverified$' <<<"$result" ||
      grep -Fxq 'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified' <<<"$result" ||
      grep -Fxq 'DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required' <<<"$result"; then
    if (( run_status == 0 )); then run_status=1; fi
  fi
fi
case $target in
  native_command_clear)
    panic_site=$(awk '/^thread .* panicked at / { print; exit }' <<<"$result" | sed -nE \
      "s/^thread '${selected}'( \\([0-9]{1,10}\\))? panicked at src\\/(native_command_clear_tests|native_health_metadata_tests)\\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\\2 line=\\3 column=\\4/p")
    if [[ -z $panic_site ]]; then panic_site='DOCKERLENS_NATIVE_PANIC: source=native_command_clear_tests location=unavailable'; fi
    ;;
  native_lifecycle | native_runtime_filesystem | native_tmpfs_effect | native_health_start_interval_boundary | native_lifecycle_default_effect | native_hostname | native_shm_size | native_supplementary_groups | native_kernel_settings | native_pids | native_nofile | native_device_mapping | native_memory | native_capabilities | native_logging)
    # The first panic is primary even when later bounded cleanup also fails.
    # Never project arbitrary panic payloads, paths, native IDs or timestamps.
    lifecycle_source=native_lifecycle_tests
    if [[ $target == native_runtime_filesystem ]]; then lifecycle_source=native_runtime_filesystem_tests; fi
    if [[ $target == native_tmpfs_effect ]]; then lifecycle_source=native_tmpfs_effect_tests; fi
    if [[ $target == native_health_start_interval_boundary ]]; then lifecycle_source=native_health_start_interval_boundary_tests; fi
    if [[ $target == native_lifecycle_default_effect ]]; then lifecycle_source=native_lifecycle_default_effect_tests; fi
    if [[ $target == native_hostname ]]; then lifecycle_source=native_hostname_tests; fi
    if [[ $target == native_shm_size ]]; then lifecycle_source=native_shm_size_tests; fi
    if [[ $target == native_supplementary_groups ]]; then lifecycle_source=native_supplementary_groups_tests; fi
    if [[ $target == native_kernel_settings ]]; then lifecycle_source=native_kernel_settings_tests; fi
    if [[ $target == native_pids ]]; then lifecycle_source=native_pids_tests; fi
    if [[ $target == native_nofile ]]; then lifecycle_source=native_nofile_tests; fi
    if [[ $target == native_device_mapping ]]; then lifecycle_source=native_device_mapping_tests; fi
    if [[ $target == native_memory ]]; then lifecycle_source=native_memory_tests; fi
    if [[ $target == native_capabilities ]]; then lifecycle_source=native_capabilities_tests; fi
    if [[ $target == native_logging ]]; then lifecycle_source=native_logging_tests; fi
    panic_site=$(awk -v cleanup="$pids_cleanup_refusal" '
      cleanup != "" && cleanup !~ / outcome=panic$/ && /^DOCKERLENS_NATIVE_CHECK: pids_cleanup$/ { exit }
      /^thread .* panicked at / { print; exit }
    ' <<<"$result" | sed -nE \
      "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(${lifecycle_source}|native_lifecycle_tests|native_health_metadata_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p")
    if [[ -z $panic_site && ( -z $pids_cleanup_refusal || $pids_cleanup_refusal == *' outcome=panic' ) ]]; then panic_site="DOCKERLENS_NATIVE_PANIC: source=$lifecycle_source location=unavailable"; fi
    ;;
  native_stop_signal)
    # Select the first panic of any thread before projecting an allowed site;
    # never substitute a later selected-thread join/resume panic for a worker.
    panic_site=$(awk '/^DOCKERLENS_NATIVE_CHECK: stop_signal_cleanup(_unverified)?$/ { exit } /^thread .* panicked at / { print; exit }' <<<"$result" | sed -nE \
      "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(native_stop_signal_tests|native_health_metadata_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p")
    if [[ -z $panic_site && -n $stop_signal_lifecycle ]]; then
      panic_site=$(awk '/^DOCKERLENS_NATIVE_CHECK: stop_signal_cleanup(_unverified)?$/ { cleanup=1 } cleanup && /^thread .* panicked at / { print; exit }' <<<"$result" | sed -nE \
        "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(native_stop_signal_tests|native_health_metadata_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p" | sed -n '1p')
    fi
    if [[ -z $panic_site ]]; then panic_site='DOCKERLENS_NATIVE_PANIC: source=native_stop_signal_tests location=unavailable'; fi
    ;;
  native_network_attachment)
    # The first panic before cleanup is causal, even if its site is unavailable.
    # Never substitute a later selected-thread cleanup or aggregate assertion.
    if [[ $selected == native_network_attachment_tests::live_network_attachments_match_engine ]]; then
      panic_site=$(awk '/^DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup(_unverified)?$/ { exit } /^[[:space:]]*thread .* panicked at([[:space:]]|$)/ { print; exit }' <<<"$result" | sed -nE \
        "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(native_network_attachment_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p")
    fi
    if [[ -z $panic_site ]]; then
      panic_site='DOCKERLENS_NATIVE_PANIC: source=native_network_attachment_tests location=unavailable'
    fi
    ;;
  native_bind_relabel)
    # The test catches its original assertion, then cleans up and may panic at
    # a final aggregate assertion. Only the first selected-test site before the
    # first exact cleanup marker identifies the causal assertion. Never export
    # the panic message, thread text, private suffixes or an absolute build path.
    panic_site=$(sed -nE \
      -e '/^DOCKERLENS_NATIVE_CHECK: bind_relabel_cleanup(_unverified)?$/q' \
      -e "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(native_bind_relabel_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p" \
      <<<"$result" | sed -n '1p')
    if [[ -z $panic_site ]]; then
      panic_site='DOCKERLENS_NATIVE_PANIC: source=native_bind_relabel_tests location=unavailable'
    fi
    ;;
  native_port)
    # Optional IPv6 follow-ups catch panics before the original HTTP assertion.
    # Project only the first selected panic outside valid diagnostic scopes;
    # buffer it until the whole event stream proves balanced and well-formed.
    # Malformed scopes yield a constant uncertainty result, never a source site.
    panic_site=$(sed -nE \
      -e "s/^thread '${selected}'( \([0-9]{1,10}\))? panicked at src\/(native_port_tests)\.rs:([0-9]{1,6}):([0-9]{1,4}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p" \
      -e '/^[[:space:]]*DOCKERLENS_NATIVE_PORT_DIAGNOSTIC_SCOPE/p' <<<"$result" | awk '
        $0 == "DOCKERLENS_NATIVE_PORT_DIAGNOSTIC_SCOPE: begin" {
          if (active) invalid=1
          active=1
          next
        }
        $0 == "DOCKERLENS_NATIVE_PORT_DIAGNOSTIC_SCOPE: end" {
          if (!active) invalid=1
          active=0
          next
        }
        /^DOCKERLENS_NATIVE_PANIC:/ {
          if (!active && first == "") first=$0
          next
        }
        { invalid=1 }
        END {
          if (invalid || active) print "DOCKERLENS_NATIVE_PORT_SCOPE_DIAG: state=invalid"
          else if (first != "") print first
        }')
    ;;
  native_target | native_volume | native_network | native_volume_label | native_container | native_identity | native_external_network)
    if (( !exact_network_rich )) || [[ -n $edge_dns_causal || $result != *'DOCKERLENS_NATIVE_RICH'* ]]; then
      panic_site=$(sed -nE "s/^thread '.*'( \([0-9]{1,10}\))? panicked at src\/(${target}_tests)\.rs:([0-9]{1,6}):([0-9]{1,4}):$/DOCKERLENS_NATIVE_PANIC: source=\2 line=\3 column=\4/p" <<<"$result" | tail -n 1)
    fi
    ;;
esac
if (( run_status != 0 )); then
  echo "required native test $target::$test_name failed (exit $run_status)" >&2
  if [[ -n $pids_setup_refusal ]]; then echo "$pids_setup_refusal" >&2; fi
  if [[ -n $pids_measurement_refusal ]]; then echo "$pids_measurement_refusal" >&2; fi
  if [[ -n $pids_cleanup_refusal ]]; then echo "$pids_cleanup_refusal" >&2; fi
  if [[ -n $nofile_failure_context ]]; then printf '%s\n' "$nofile_failure_context" >&2; fi
  if [[ -n $memory_context_failure ]]; then printf '%s\n' "$memory_context_failure" >&2; fi
  if [[ -n $port_causal_marker && $port_causal_marker != "$marker" ]]; then echo "$port_causal_marker" >&2; fi
  if [[ -n $edge_dns_causal ]]; then printf "%s\n" "$edge_dns_causal" >&2; fi
  if [[ -n $marker && $marker != "${edge_dns_causal%%$'\n'*}" ]]; then echo "$marker" >&2; fi
  if [[ $target == native_target && $test_name == live_target_render_matches_engine ]]; then
    awk '
      /^thread .* panicked at / {
        if (!panic_seen &&
            $0 ~ /^thread \047native_target_tests::live_target_render_matches_engine\047( \([0-9]{1,10}\))? panicked at src\/native_target_tests\.rs:[0-9]{1,6}:[0-9]{1,4}:$/)
          causal = candidate
        panic_seen = 1
        next
      }
      $0 == "DOCKERLENS_NATIVE_CHECK: target_traffic" { role = "source"; candidate = ""; next }
      $0 == "DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro_inspected" { role = "volume_ro"; candidate = ""; next }
      /^DOCKERLENS_NATIVE_CHECK: target_start_/ { next }
      /^DOCKERLENS_NATIVE_CHECK: / { role = ""; candidate = ""; next }
      /^[[:space:]]*DOCKERLENS_NATIVE_TARGET_START/ {
        seen++
        if (!panic_seen && role != "" && $0 ~ ("^DOCKERLENS_NATIVE_TARGET_START: role=" role " exit=(spawn|wait|capture_timeout|capture_failed|exit_124|exit_125|exit_126_or_127|exit_137|cli_nonzero|signal)$"))
          candidate = $0
      }
      END { if (seen == 1 && causal != "") print causal }
    ' <<<"$result" >&2
  fi
  if [[ $target == native_target && $test_name == live_target_render_matches_engine &&
        $result == *DOCKERLENS_NATIVE_TARGET_RENDER* ]]; then
    # Project one closed target operation in the phase of its first native panic.
    # Repeated, out-of-stage or malformed diagnostics have no public result.
    awk '
      /^thread .* panicked at / {
        if (!panic_seen && phase != "" &&
            $0 ~ /^thread \047native_target_tests::live_target_render_matches_engine\047( \([0-9]{1,10}\))? panicked at src\/native_target_tests\.rs:[0-9]{1,6}:[0-9]{1,4}:$/)
          causal = candidate
        panic_seen = 1
      }
      $0 == "DOCKERLENS_NATIVE_CHECK: read_only_api" { phase = "render"; candidate = ""; render_count++; next }
      $0 == "DOCKERLENS_NATIVE_CHECK: target_shape_bind_rw" {
        phase = render_count == 1 ? "bind" : ""
        candidate = ""
        bind_count++
        next
      }
      /^DOCKERLENS_NATIVE_CHECK: / { phase = ""; next }
      /^[[:space:]]*DOCKERLENS_NATIVE_TARGET_RENDER/ {
        seen++
        if (panic_seen) next
        if (phase == "bind" && $0 ~ /^DOCKERLENS_NATIVE_TARGET_RENDER: stage=bind_rw_(create|inspect|start) exit=(http_bad_request|http_forbidden|http_not_found|http_conflict|http_server|http_rejected|connect|timeout|curl_nonzero|signal|unexpected_status)$/)
          candidate = $0
        if (phase == "render" && ($0 ~ /^DOCKERLENS_NATIVE_TARGET_RENDER: stage=(network_create|volume_create|container_create|network_lookup|volume_lookup|container_start) exit=(http_bad_request|http_forbidden|http_not_found|http_conflict|http_server|http_rejected|connect|timeout|curl_nonzero|signal)$/ ||
            $0 ~ /^DOCKERLENS_NATIVE_TARGET_RENDER: stage=(tcp_read|udp_send|udp_read) exit=(exit_124|exit_125|exit_126_or_127|exit_137|cli_nonzero|signal)$/ ||
            $0 ~ /^DOCKERLENS_NATIVE_TARGET_RENDER: stage=tcp_read exit=exit_125 stderr=(empty|unavailable|unclassified|inner_socket|oci_create|oci_start|oci_exec|containerd_task|daemon_response)$/ ||
            $0 ~ /^DOCKERLENS_NATIVE_TARGET_RENDER: stage=tcp_read exit=exit_125 stderr=oci_create detail=(stage[12]_(eagain|permission)|final_pid_pipe_(eof|reset)|init_pipe_(eof|reset)|resource_unavailable|file_descriptors|memory|storage|permission|invalid_argument)$/))
          candidate = $0
      }
      END { if (render_count == 1 && bind_count <= 1 && seen == 1 && causal != "") print causal }
    ' <<<"$result" >&2
  fi
  if [[ -n $lifecycle_causal_marker && $lifecycle_causal_marker != "$marker" ]]; then echo "$lifecycle_causal_marker" >&2; fi
  if [[ -n $lifecycle_stage ]]; then echo "$lifecycle_stage" >&2; fi
  if [[ -n $lifecycle_handoff ]]; then echo "$lifecycle_handoff" >&2; fi
  if [[ -n $health_metadata_causal_marker && $health_metadata_causal_marker != "$marker" ]]; then echo "$health_metadata_causal_marker" >&2; fi
  if (( exact_health_context && !raw_capture_invalid && !foreign_family && original_run_status == 101 )); then
    # Match the exact failed libtest envelope around the one closed health row.
    # A serial uncaptured test may share its start prefix with the first phase.
    awk -v selected="$selected" '
      function refuse() { invalid=1; exit }
      BEGIN {
        prefix="test " selected " ... "
        context="DOCKERLENS_NATIVE_CHECK: health_metadata_context"
        cleanup="DOCKERLENS_NATIVE_CHECK: health_metadata_cleanup"
        footer=": test failed, to rerun pass `--lib`"
        escape=sprintf("%c", 27)
        state="preamble"
      }
      /DOCKERLENS_NATIVE_CHECK: health_metadata_evidence|^[[:space:]]*successes:/ { refuse() }
      !NF { next }
      state == "preamble" {
        if ($0 == "running 1 test") state="result"
        else if ($0 ~ /^[[:space:]]*(running |test |failures:|----|FAILED$)/ ||
                 $0 ~ /DOCKERLENS_NATIVE_(CHECK: health_metadata_|HEALTH_CONTEXT_FAILURE)/) refuse()
        next
      }
      state == "result" {
        if ($0 == prefix "FAILED") { state="heading"; mode="capture"; next }
        if ($0 == prefix || $0 == prefix context) {
          state="context"; mode="serial"
          if ($0 == prefix) next
          $0=context
        } else refuse()
      }
      state == "heading" {
        if ($0 != "failures:") refuse()
        state=(mode == "capture" ? "capture" : "roster_heading")
        next
      }
      state == "capture" {
        if ($0 != "---- " selected " stdout ----") refuse()
        state="context"; next
      }
      state == "context" {
        if ($0 != context) refuse()
        state="body"; next
      }
      state == "body" {
        if (mode == "capture" && $0 == "failures:") {
          if (!cleaned) refuse()
          state="roster"; next
        }
        if (mode == "serial" && $0 == "FAILED") {
          if (!cleaned) refuse()
          state="heading"; next
        }
        if ($0 == cleanup) {
          if (closed == "" || cleaned) refuse()
          cleaned=1; next
        }
        if ($0 == cleanup "_unverified" && cleaned && !cleanup_refused) {
          cleanup_refused=1; next
        }
        if ($0 ~ /DOCKERLENS_NATIVE_HEALTH_CONTEXT_FAILURE/) {
          if (closed || cleaned ||
              !($0 ~ /^DOCKERLENS_NATIVE_HEALTH_CONTEXT_FAILURE: operation=(version_get|version_cli|info_get|security_cli|daemon_uid|package|base_image|acquire|facts) reason=(assertion|stream_limit|child_timeout|child_failed)$/ ||
                $0 ~ /^DOCKERLENS_NATIVE_HEALTH_CONTEXT_FAILURE: operation=daemon_uid reason=uid_(zero|malformed|multiple_unverified|binding_changed|late|mode_mismatch)$/ ||
                $0 == "DOCKERLENS_NATIVE_HEALTH_CONTEXT_FAILURE: operation=facts reason=uid_binding_changed")) refuse()
          closed=$0; next
        }
        if ($0 ~ /^[[:space:]]*(running |test |failures:|----|FAILED$)/ ||
            $0 ~ /DOCKERLENS_NATIVE_CHECK: health_metadata_/) refuse()
        next
      }
      state == "roster_heading" {
        if ($0 != "failures:") refuse()
        state="roster"; next
      }
      state == "roster" {
        if ($0 != "    " selected) refuse()
        state="summary"; next
      }
      state == "summary" {
        if ($0 !~ /^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out(; finished in [0-9]+(\.[0-9]+)?s|;)?$/)
          refuse()
        state="footer"; next
      }
      state == "footer" {
        if ($0 != "error" footer && $0 != escape "[1m" escape "[91merror" escape "[0m" footer) refuse()
        state="done"; next
      }
      { refuse() }
      END { if (!invalid && (state == "footer" || state == "done")) print closed }
    ' <<<"$result" >&2
  fi
  if [[ -n $stop_signal_causal_marker && $stop_signal_causal_marker != "$marker" ]]; then echo "$stop_signal_causal_marker" >&2; fi
  if [[ -n $stop_signal_stage ]]; then echo "$stop_signal_stage" >&2; fi
  if [[ -n $stop_signal_lifecycle ]]; then echo "$stop_signal_lifecycle" >&2; fi
  if [[ -n $network_attachment_causal_marker && $network_attachment_causal_marker != "$marker" ]]; then echo "$network_attachment_causal_marker" >&2; fi
  if [[ -n $network_attachment_diagnostics ]]; then printf '%s\n' "$network_attachment_diagnostics" >&2; fi
  if [[ -n $network_rich_diagnostics ]]; then printf '%s\n' "$network_rich_diagnostics" >&2; fi
  if [[ -n $bind_relabel_causal_marker && $bind_relabel_causal_marker != "$marker" ]]; then echo "$bind_relabel_causal_marker" >&2; fi
  if [[ -n $external_network_causal_marker && $external_network_causal_marker != "$marker" ]]; then echo "$external_network_causal_marker" >&2; fi
  if [[ -n $port_diagnostics ]]; then printf '%s' "$port_diagnostics" >&2; fi
  if [[ -n $port_daemon_uid ]]; then echo "$port_daemon_uid" >&2; fi
  if [[ -n $dns_diag ]]; then echo "$dns_diag" >&2; fi
  if [[ -n $collision_dns_diag ]]; then echo "$collision_dns_diag" >&2; fi
  if [[ -n $reason_marker ]]; then echo "$reason_marker" >&2; fi
  if [[ -n $error_category ]]; then echo "$error_category" >&2; fi
  if [[ -n $network_cli_diag ]]; then echo "$network_cli_diag" >&2; fi
  if [[ -n $wget_diag ]]; then echo "$wget_diag" >&2; fi
  if [[ -n $control_subnet_diag ]]; then echo "$control_subnet_diag" >&2; fi
  if [[ -n $internal_subnet_diag ]]; then echo "$internal_subnet_diag" >&2; fi
  if [[ -n $default_bridge_subnet_diag ]]; then echo "$default_bridge_subnet_diag" >&2; fi
  if [[ -n $internal_cleanup ]]; then echo "$internal_cleanup" >&2; fi
    if [[ -n $inner_topology_diag ]]; then echo "$inner_topology_diag" >&2; fi
  if [[ -n $network_attachment_transport ]]; then echo "$network_attachment_transport" >&2; fi
  if [[ -n $hostname_child ]]; then echo "$hostname_child" >&2; fi
  if [[ -n $command_clear_child ]]; then echo "$command_clear_child" >&2; fi
  if [[ -n $shm_start ]]; then echo "$shm_start" >&2; fi
  if [[ -n $supplementary_stage ]]; then echo "$supplementary_stage" >&2; fi
  if [[ -n $kernel_start ]]; then echo "$kernel_start" >&2; fi
  if (( exact_capabilities && original_run_status == 101 && !raw_capture_invalid && !foreign_family )); then
    # Bind the optional static row to the first panic at the current shared
    # success guard using the authoritative panic projection.
    capabilities_guard=$(awk '
      /^[[:space:]]*"original native command must complete successfully\{\}",$/ &&
        previous ~ /^[[:space:]]*self.status.success\(\),$/ &&
        assertion ~ /^[[:space:]]*assert!\($/ { hits++; line = NR - 2 }
      { assertion = previous; previous = $0 }
      END { if (hits == 1) print line }
    ' "$script_dir/../src/native_health_metadata_tests.rs" 2>/dev/null) || capabilities_guard=
    if [[ -n $capabilities_guard &&
          $panic_site == "DOCKERLENS_NATIVE_PANIC: source=native_health_metadata_tests line=$capabilities_guard column=9" ]]; then
      LC_ALL=C awk -v selected="$selected" '
        BEGIN {
          family = "DOCKERLENS_NATIVE_CAPABILITIES_COMMAND"
          message = "original native command must complete successfully"
          uncaptured_context = "test " selected " ... DOCKERLENS_NATIVE_CHECK: capabilities_context"
        }
        # Uncaptured libtest can put its test-name prefix on the first marker.
        /^DOCKERLENS_NATIVE_CHECK: capabilities_(context|effects|cleanup)$/ || $0 == uncaptured_context {
          name = ($0 == uncaptured_context ? "capabilities_context" : $2)
          if (stage[name]) invalid = 1
          stage[name] = NR
          next
        }
        /DOCKERLENS_NATIVE_CHECK[[:space:]:]+capabilities([_[:space:]]|$)/ { invalid = 1 }
        # Either custody family bars a final read even if malformed. Direct
        # cleanup writes may precede the captured work output in libtest.
        /DOCKERLENS_NATIVE_CHECK[[:space:]:]+lifecycle_cleanup([_[:space:]]|$)/ ||
          /DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP/ { cleanup_custody = 1 }
        /^thread .* panicked at / {
          if (!primary) primary = NR
          else if (!secondary) secondary = NR
          last_panic = NR
        }
        /^[[:space:]]*test[[:space:]]+result([[:space:]:]|$)/ {
          if (summary_line ||
              $0 !~ /^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;( finished in [0-9]+\.[0-9]+s)?$/) invalid = 1
          summary_line = NR
        }
        index($0, family) {
          seen++
          if (primary && NR == primary + 2 && previous == message &&
              $0 ~ /^DOCKERLENS_NATIVE_CAPABILITIES_COMMAND: scope=[a-z_]+ role=[a-z-]+ op=[a-z_]+ route=(cli|http|outer) termination=(exit|signal|unknown) code=(0|[1-9][0-9]?[0-9]?)( stderr=(empty|unclassified))?$/) {
            rendered = $3 ~ /^role=(add|drop|both)-rendered$/
            known = rendered || $3 ~ /^role=(default|add|drop|both|drop-all|netbind-only|all|all-minus-sysadmin)-cli$/
            status = ($6 == "termination=exit" && substr($7, 6) + 0 >= 1 && substr($7, 6) + 0 <= 255) ||
                     ($6 == "termination=signal" && substr($7, 6) + 0 >= 1 && substr($7, 6) + 0 <= 64) ||
                     ($6 == "termination=unknown" && $7 == "code=0")
            work = $2 == "scope=slot" && known &&
                   (($4 == "op=check_absent" && $5 == "route=http") ||
                    ($4 ~ /^op=(create|start)$/ && $5 == (rendered ? "route=http" : "route=cli")) ||
                    ($4 ~ /^op=(bind_inspect|created_inspect|running_inspect|after_inspect|observe)$/ && $5 == "route=cli"))
            tail = $3 == "role=none" &&
                   (($2 == "scope=post_effects" && $4 == "op=daemon_health" && $5 == "route=http") ||
                    ($2 == "scope=final" &&
                     (($4 == "op=image_inspect" && $5 == "route=http") || ($4 == "op=outer_inspect" && $5 == "route=outer"))))
            stderr_scope = NF == 7 ||
                           ($2 == "scope=slot" && $3 == "role=netbind-only-cli" &&
                            $4 == "op=start" && $5 == "route=cli" && $6 == "termination=exit")
            if (status && stderr_scope && (work || tail)) {
              causal = $0
              final_read = ($2 == "scope=final")
            }
          }
        }
        { previous = $0 }
        END {
          context = stage["capabilities_context"]
          effects = stage["capabilities_effects"]
          cleanup = stage["capabilities_cleanup"]
          if (invalid || seen != 1 || causal == "" || !context || !effects || !cleanup ||
              context >= effects || effects >= primary || summary_line <= last_panic || summary_line <= cleanup) exit
          if (final_read) {
            if (cleanup <= effects || cleanup >= primary || cleanup_custody || secondary) exit
          } else if (cleanup <= primary + 2 || (secondary && secondary <= cleanup)) exit
          print causal
        }
      ' <<<"$result" >&2 || true
    fi
  fi
  if [[ -n $panic_site ]]; then echo "$panic_site" >&2; fi
  if [[ -n $summary ]]; then
    echo "$summary" >&2
  fi
  if (( exact_shm_size && !raw_capture_invalid && !foreign_family && original_run_status == 101 )); then
    project_shm_refusal
  fi
  exit 1
fi
if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;' <<<"$result"; then
  echo "required native test $target::$test_name did not execute exactly once (exit $run_status)" >&2
  if [[ -n $summary ]]; then
    echo "$summary" >&2
  fi
  exit 1
fi
if [[ -n $capture_directory ]] && ! remove_native_capture; then exit 1; fi
if [[ $target == native_port && $test_name == live_port_publications_match_engine &&
      ${NATIVE_LANE:-} == debian11-rootless && ${NATIVE_DAEMON_MODE:-} == rootless ]]; then
  listener_marker='DOCKERLENS_NATIVE_CHECK: port_serving_listener_verified'
  LC_ALL=C awk -v marker="$listener_marker" -v prefix="test $selected ... " '
    $0 == marker || $0 == prefix marker { count++ }
    END { if (count == 1) print marker }
  ' <<<"$result"
fi
echo "required native test passed: $target::$test_name"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  run_exact_native_test "$@"
fi
