#!/usr/bin/env bash
# Fixed test-only argv seam. The calling sudo/timeout/capture owns this process.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
source "$script_dir/native-outer-runtime.sh"
refuse() { echo 'native outer command refused' >&2; exit 2; }
[[ $# -ge 5 && $1 == --engine && $3 == --directory ]] || refuse
engine=$2 directory=$4 operation=$5
shift 5
[[ $engine == podman || $engine == docker ]] || refuse
[[ $directory == /* && -d $directory && ! -L $directory ]] || refuse
if [[ $operation == preflight ]]; then
  [[ $# == 0 ]] || refuse
  native_outer_select "$engine" "$directory" || refuse
else
  # Custody validation and later observations share the original caller's
  # privilege, timer and process group, including during attach itself.
  native_outer_helper() { python3 "$native_outer_script_dir/native-outer-observation.py" "$@"; }
  native_outer_attach "$engine" "$directory" || refuse
fi
# Never create a second command/invocation budget. Existing caller timers apply
# to the whole operation, including both observations of a Docker snapshot.
native_outer_command() { shift; "${native_outer_cmd[@]}" "$@"; }
identity() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]]; }
cid() { [[ $1 =~ ^[0-9a-f]{64}$ ]]; }
pin() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_./:-]+@sha256:[0-9a-f]{64}$ ]]; }
case $operation in
  pids-controller)
    # One fixed native-fixture controller, outside the measured inner leaves.
    # Preserve the caller's original actor, selected backend and whole-session
    # timer. This is not a generic interactive command or executable broker.
    [[ $# == 5 ]] && cid "$1" || refuse
    [[ $2 =~ ^[A-Za-z0-9]{8}$ && $4 =~ ^[0-9a-f]{32}$ && $5 =~ ^[1-9][0-9]{0,18}$ ]] || refuse
    case $3 in debian11-rootful|debian11-rootless|upstream-rootful|upstream-rootless) ;; *) refuse ;; esac
    exec "${native_outer_cmd[@]}" exec -i --user 0 "$1" \
      /dockerlens-native/pids-worker/native-pids-worker serve "$2" "$3" "$4" "$5" ;;
  check-context) [[ $# == 0 ]] || refuse ;;
  preflight)
    native_outer_preflight || refuse
    printf '%s\n' "$native_outer_store_root" ;;
  exec)
    flags=()
    if [[ ${1:-} == --user ]]; then
      [[ $# -ge 4 && $2 =~ ^[0-9]{1,10}$ ]] || refuse
      flags=(--user "$2"); shift 2
    fi
    [[ $# -ge 2 ]] && identity "$1" || refuse
    exec "${native_outer_cmd[@]}" exec "${flags[@]}" "$@" ;;
  dns-peer-journal)
    # Keep the monitored shell alive through the original timer's one-second
    # KILL grace if TERM interrupts a pipe with a surviving child.
    trap 'sleep 2; exit 2' TERM
    # This operation is a read of one job-owned Debian daemon, never a caller command.
    [[ $engine == docker && ${GITHUB_REPOSITORY:-} == Strukturpiloten/docker-lens &&
       $# == 4 && $directory =~ /dockerlens-native[.]([A-Za-z0-9]{8})$ ]] || refuse
    run=${BASH_REMATCH[1]}
    cid "$1" && cid "$2" && [[ $1 != "$2" && $3 =~ ^[1-9][0-9]{15}$ && $4 =~ ^[1-9][0-9]{15}$ ]] || refuse
    (( $4 >= $3 && $4 - $3 <= 75000000 )) || refuse
    creation=$(native_outer_helper created-cid "$directory/outer-create.cid") || refuse
    [[ $creation == "$1" ]] || refuse
    # Read the launcher's one Renovate-owned literal as data. The caller cannot
    # supply a replacement image, and the CID and observed image must agree.
    pin_record=$(sed -nE '/^[[:space:]]*(export[[:space:]]+)?DEBIAN_ROOTLESS_IMAGE=/p' "$script_dir/native-conformance.sh") || refuse
    pin_assignment="^DEBIAN_ROOTLESS_IMAGE='(ghcr[.]io/strukturpiloten/docker-debian-11-conformance-rootless:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@sha256:[a-f0-9]{64})'$"
    [[ $pin_record =~ $pin_assignment ]] || refuse
    native_outer_daemon_binding "$1" "dl-native-$run" io.dockerlens.native-run "$run" "${BASH_REMATCH[1]}" >/dev/null || refuse
    # Read the guest's own journal, including volatile storage, as the same
    # guest UID used for the ordinary systemd readiness check.
    if observation=$(
      set +e
      "${native_outer_cmd[@]}" exec --user=0:0 "$1" /usr/bin/timeout --signal=TERM --kill-after=1s 2s \
        /usr/bin/journalctl --boot=0 --no-pager --quiet --utc --output=json --lines=33 \
        --output-fields=MESSAGE,_BOOT_ID,_UID,_SYSTEMD_USER_UNIT,_SYSTEMD_INVOCATION_ID \
        --since="@$(( $3 / 1000000 ))" --until="@$(( ($4 + 999999) / 1000000 ))" \
        _UID=1000 _SYSTEMD_USER_UNIT=docker.service 2>/dev/null |
        python3 -IB "$script_dir/native-dns-peer-journal.py" "$2" "$3" "$4"
      pipeline=("${PIPESTATUS[@]}")
      case "${pipeline[0]}:${pipeline[1]}" in
        0:0) exit 0 ;;
        124:*) exit 10 ;;
        0:*) exit 11 ;;
        *) exit 12 ;;
      esac
    ); then
      printf '%s\n' "$observation"
    else
      # Never forward a projection from an incomplete query.
      case $? in
        10) printf 'query_deadline\n' ;;
        11) printf 'reader_refused\n' ;;
        12) printf 'query_failed\n' ;;
        *) refuse ;;
      esac
    fi ;;
  inspect)
    [[ $# == 3 && $1 == --format ]] && identity "$3" || refuse
    case $2 in
      '{{json .}}') native_outer_snapshot "$3" ;;
      '{{json .NetworkSettings.Networks}}'|'{{.State.Running}}'|'{{.Id}}|{{.State.Pid}}|{{.State.StartedAt}}|{{.State.Running}}|{{index .Config.Labels "io.dockerlens.native-run"}}')
        exec "${native_outer_cmd[@]}" inspect --format "$2" "$3" ;;
      *) refuse ;;
    esac ;;
  snapshot) [[ $# == 1 ]] && cid "$1" || refuse; native_outer_snapshot "$1" ;;
  pids-final-snapshot)
    [[ $# == 1 ]] && cid "$1" || refuse
    native_outer_snapshot "$1" pids-final ;;
  observe) [[ $# == 2 ]] || refuse; native_outer_observe "$@" ;;
  presence) [[ $# == 2 ]] || refuse; native_outer_presence "$@" "$directory" ;;
  binding) [[ $# == 5 ]] || refuse; native_outer_binding "$@" ;;
  daemon-binding) [[ $# == 5 ]] || refuse; native_outer_daemon_binding "$@" ;;
  remove) [[ $# == 4 ]] || refuse; native_outer_remove "$@" "$directory" ;;
  apparmor-presence)
    [[ $engine == docker && $# == 2 ]] || refuse
    native_outer_exact_container_query "$@" || refuse
    exec "${native_outer_cmd[@]}" "${native_outer_exact_query[@]}" ;;
  apparmor)
    [[ $engine == docker && $# -ge 3 && $2 == upstream-rootless && $3 =~ ^[0-9a-f]{32}$ ]] || refuse
    case "$1:$#" in
      prepare:6|load:3|verify:3|cleanup:3)
        exec python3 -B "$script_dir/native-runner-apparmor.py" "$1" "$directory" "${@:2}" ;;
      *) refuse ;;
    esac ;;
  create-daemon)
    [[ $# == 10 || $# == 11 ]] || refuse
    declare -A held=([name]="$1" [run]="$2" [owner_key]="$3" [network]="$4" [volume]="$5"
      [socket_dir]="$6" [guest_dir]="$7" [lane]="$8" [image]="$9" [log_path]="${10}")
    if [[ $# == 11 ]]; then
      [[ ${11} =~ ^[0-9a-f]{32}$ ]] || refuse
      held[apparmor_nonce]=${11}
      trap native_outer_apparmor_wait_owner HUP INT TERM
    fi
    native_outer_create_daemon held ;;
  create-paperless-daemon)
    [[ $# == 1 ]] || refuse
    run=$(native_outer_box_run) || refuse
    # The create helper receives this array by name.
    # shellcheck disable=SC2034
    declare -A held=([name]="bf-docker-core-$run" [run]="$run" [owner_key]=io.boxferry.docker-core-run
      [network]=podman [volume]="bf-docker-core-data-$run" [socket_dir]="$directory/socket"
      [guest_dir]=/boxferry-core [lane]=upstream-rootless [image]="$1" [log_path]="$directory/outer.log")
    native_outer_create_daemon held paperless ;;
  box-systemd-ready)
    [[ $# == 4 && $4 == /* && $4 != / ]] && cid "$1" && pin "$3" || refuse
    native_outer_box_systemd_ready "$@" ;;
  prepare-data) [[ $# == 5 ]] || refuse; native_outer_prepare_data "$@" ;;
  check-mounts)
    [[ $# == 6 && $6 == /* && $6 != / ]] || refuse
    native_outer_store_root=$6
    native_outer_check_mounts "${@:1:5}" ;;
  pull) [[ $# == 1 ]] && pin "$1" || refuse; exec "${native_outer_cmd[@]}" pull "$1" ;;
  image-info)
    [[ $# == 1 ]] && pin "$1" || refuse
    native_outer_command 8 image inspect --format '{{json .}}' "$1" | native_outer_helper image-info ;;
  image-save)
    [[ $# == 2 ]] && pin "$1" && [[ $2 == "$directory/busybox.tar" && ! -e $2 && ! -L $2 ]] || refuse
    archive=$2
    cleanup_archive() { local status=$?; if (( status != 0 )); then rm -f -- "$archive"; fi; exit "$status"; }
    trap cleanup_archive EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ $engine == podman ]]; then
      native_outer_command 60 save --format docker-archive --output "$archive" "$1"
    else
      native_outer_command 60 save --output "$archive" "$1"
    fi ;;
  copy-into)
    [[ $# == 3 ]] && cid "$1" && [[ $2 == "$directory/busybox.tar" && -f $2 && ! -L $2 && $3 == /tmp/bf-core-busybox.tar ]] || refuse
    exec "${native_outer_cmd[@]}" cp "$2" "$1:$3" ;;
  logs) [[ $# == 1 ]] && cid "$1" || refuse; exec "${native_outer_cmd[@]}" logs --tail 80 "$1" ;;
  volume-create)
    [[ $# == 3 ]] && identity "$1" && identity "$3" && [[ $2 =~ ^io\.(dockerlens\.native-run|boxferry\.docker-core-run)$ ]] || refuse
    exec "${native_outer_cmd[@]}" volume create --label "$2=$3" "$1" ;;
  volume-path)
    [[ $# == 3 ]] || refuse
    native_outer_observe volume "$1" | native_outer_helper volume-path "$@" ;;
  volume-remove)
    [[ $# == 3 ]] || refuse
    native_outer_binding volume "$1" "$1" "$2" "$3" >/dev/null || refuse
    native_outer_command 8 volume rm "$1" >/dev/null || refuse
    status=0
    native_outer_presence volume "$1" "$directory" || status=$?
    (( status == 1 )) || refuse ;;
  *) refuse ;;
esac
