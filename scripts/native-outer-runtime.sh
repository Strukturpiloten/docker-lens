#!/usr/bin/env bash
# Test-only canonical outer-engine seam. Sourcing defines functions only; no
# probes, startup, privilege escalation, environment changes or native authority.
# Callers retain aggregate/watchdog/cleanup owners and exact candidate admission.
# Reviewed consumer snapshots can hold native_gnu_timeout.py as mode 0600.

# The caller's exact source/evidence owns pin selection. This mapping admits
# only the two reviewed image families for their respective lanes.
native_outer_systemd_fixture_lane() {
  case "${1%%:*}" in
    ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless) printf '%s\n' debian11-rootless ;;
    ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless) printf '%s\n' upstream-rootless ;;
    *) return 2 ;;
  esac
}

native_outer_fixture_image_mode() {
  local lane=$1 image=$2 owner=$3 guest=$4 required_lane
  if ! required_lane=$(native_outer_systemd_fixture_lane "$image"); then
    printf '%s\n' "${lane##*-}"
    return
  fi
  [[ $lane == "$required_lane" ]] || return 2
  case "$owner:$guest" in
    io.dockerlens.native-run:/dockerlens-native|io.boxferry.docker-core-run:/boxferry-core)
      printf '%s\n' rootless-systemd ;;
    *) return 2 ;;
  esac
}

native_outer_box_run() {
  if [[ $native_outer_engine == docker ]]; then
    [[ ${GITHUB_REPOSITORY:-} == Strukturpiloten/boxferry &&
       ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]] || return 2
  fi
  [[ $native_outer_directory =~ ^/tmp/boxferry-docker-core\.([A-Za-z0-9]{8})$ ]] || return 2
  printf '%s\n' "${BASH_REMATCH[1]}"
}

native_outer_box_volume_path() {
  local run=$1 volume="bf-docker-core-data-$1"
  (set -o pipefail
    native_outer_observe volume "$volume" |
      native_outer_helper volume-path "$volume" io.boxferry.docker-core-run "$run")
}

native_outer_systemd_guest_check() {
  local identity=$1 guest=$2 lane=${3-}
  native_outer_command 10 exec --user=0:0 "$identity" /bin/sh -ec '
    test "$(cat /proc/1/comm)" = systemd
    systemctl is-active --quiet user@1000.service
    manager=$(systemctl show user@1000.service --property=ControlGroup --value)
    test "$manager" = /user.slice/user-1000.slice/user@1000.service
    for controller in memory pids; do
      grep -qw "$controller" "/sys/fs/cgroup$manager/cgroup.controllers"
    done
    if test "$1" = /boxferry-core; then
      count=0
      for comm in /proc/[0-9]*/comm; do
        name=
        { IFS= read -r name <"$comm"; } 2>/dev/null || continue
        test "$name" = dockerd || continue
        awk '\''$1 == "Uid:" { rows++; if ($3 != 1000) exit 1 }
          END { if (rows != 1) exit 1 }'\'' "${comm%/comm}/status"
        count=$((count + 1))
      done
      test "$count" = 1
    fi
  ' docker-systemd-check "$guest" || return $?
  native_outer_command 10 exec --user=1000:1000 "$identity" /bin/sh -ec '
    test -w "$1"
    for socket in "$1/docker.sock" /run/user/1000/docker.sock; do
      test -S "$socket"; test ! -L "$socket"; test "$(stat -c %u "$socket")" = 1000
    done
    test ! "$1/docker.sock" -ef /run/user/1000/docker.sock
    export XDG_RUNTIME_DIR=/run/user/1000
    export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
    systemctl --user is-active --quiet docker.service
    case "$1:$2" in
      /boxferry-core:debian11-rootless)
        driver=$(docker --host=unix:///boxferry-core/docker.sock info --format "{{.Driver}}")
        test "$driver" = vfs ;;
      /boxferry-core:upstream-rootless)
        docker --host=unix:///boxferry-core/docker.sock version --format "{{.Server.Version}}" >/dev/null ;;
    esac
  ' docker-systemd-check "$guest" "$lane"
}

native_outer_rootless_systemd_check() {
  local identity=$1 name=$2 run=$3
  [[ $identity =~ ^[0-9a-f]{64}$ && $run =~ ^[A-Za-z0-9]{8}$ && $name == dl-native-$run ]] || return 2
  native_outer_binding container "$identity" "$name" io.dockerlens.native-run "$run" >/dev/null || return 2
  native_outer_systemd_guest_check "$identity" /dockerlens-native
}

native_outer_box_image() {
  [[ $1 =~ ^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || return 2
  (set -o pipefail
    native_outer_command 8 image inspect --format '{{json .}}' "$1" |
      native_outer_helper box-systemd-image "$1")
}

native_outer_box_systemd_ready() {
  local identity=$1 lane=$2 pin=$3 root=$4 run mode creation image_id volume data_path
  run=$(native_outer_box_run) || return 2
  mode=$(native_outer_fixture_image_mode "$lane" "$pin" io.boxferry.docker-core-run /boxferry-core) || return 2
  [[ $mode == rootless-systemd && -d $native_outer_directory/socket && ! -L $native_outer_directory/socket ]] || return 2
  creation=$(native_outer_helper created-cid "$native_outer_directory/outer-create.cid") || return 2
  [[ $identity == "$creation" ]] || return 2
  image_id=$(native_outer_box_image "$pin") || return 2
  volume="bf-docker-core-data-$run"
  data_path=$(native_outer_box_volume_path "$run") || return 2
  [[ $data_path == "${root%/}/volumes/$volume/_data" ]] || return 2
  (set -o pipefail
    native_outer_snapshot "$identity" |
      native_outer_helper box-systemd-container "$native_outer_engine" "$identity" "$run" "$pin" "$image_id" \
        "$native_outer_directory/socket" "$data_path") || return 2
  native_outer_systemd_guest_check "$identity" /boxferry-core "$lane"
}

native_outer_runner_identity() {
  [[ ${ImageVersion:-} =~ ^[0-9]{8}\.[0-9]+\.[0-9]+$ ]] || return 2
  # Each consumer keeps its own reviewed platform; this is not a runner range.
  case ${GITHUB_REPOSITORY:-}:${ImageOS:-} in
    Strukturpiloten/docker-lens:ubuntu26) printf '%s' ubuntu-26.04 ;;
    Strukturpiloten/boxferry:ubuntu24) printf '%s' ubuntu-24.04 ;;
    *) return 2 ;;
  esac
}

native_outer_policy() {
  case ${1-podman} in
    podman) native_outer_engine=podman ;;
    docker)
      # Accident guard, not authentication: trusted coordinator admission is
      # still mandatory. Never opt a developer's localhost into Docker.
      [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
         ${RUNNER_OS:-} == Linux && ${GITHUB_REF:-} == refs/heads/main &&
         ${GITHUB_EVENT_NAME:-} =~ ^(push|workflow_dispatch)$ &&
         ${GITHUB_REPOSITORY:-} =~ ^Strukturpiloten/(docker-lens|boxferry)$ &&
         ${ImageVersion:-} =~ ^[0-9]{8}\.[0-9]+\.[0-9]+$ ]] || return 2
      native_outer_runner_identity >/dev/null || return 2
      [[ -z ${DOCKER_HOST:-}${DOCKER_CONTEXT:-}${DOCKER_TLS_VERIFY:-}${DOCKER_CERT_PATH:-}${DOCKER_API_VERSION:-} ]] || return 2
      case ${GITHUB_REPOSITORY:-} in
        Strukturpiloten/docker-lens)
          case ${GITHUB_WORKFLOW_REF:-} in
            Strukturpiloten/docker-lens/.github/workflows/check.yml@refs/heads/main | \
            Strukturpiloten/docker-lens/.github/workflows/native-validation.yml@refs/heads/main | \
            Strukturpiloten/docker-lens/.github/workflows/release-validation.yml@refs/heads/main) ;;
            # Reusable release validation inherits its top-level dispatch context.
            Strukturpiloten/docker-lens/.github/workflows/release.yml@refs/heads/main)
              [[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]] || return 2 ;;
            *) return 2 ;;
          esac ;;
        Strukturpiloten/boxferry)
          [[ ${GITHUB_WORKFLOW_REF:-} == Strukturpiloten/boxferry/.github/workflows/reviewed-docker-consumer-validation.yml@refs/heads/main ]] || return 2 ;;
      esac
      native_outer_engine=docker ;;
    *) return 2 ;;
  esac
  [[ -z ${CONTAINER_HOST:-}${CONTAINER_CONNECTION:-}${CONTAINER_SSHKEY:-}${PODMAN_CONNECTIONS_CONF:-} ]] || return 2
}

native_outer_select() {
  local engine=${1-podman} directory=$2
  native_outer_policy "$engine" || return 2
  [[ $directory == /* && -d $directory && ! -L $directory ]] || return 2
  native_outer_script_dir=${BASH_SOURCE[0]%/*}
  native_outer_directory=$directory
  native_outer_privilege=()
  if [[ $EUID != 0 ]]; then native_outer_privilege=(sudo -n); fi
  if [[ $engine == docker ]]; then mkdir -m 0700 "$directory/docker-client" || return 2; fi
  native_outer_client "$engine" "$directory"
}

native_outer_client() {
  local engine=$1 directory=$2
  if [[ $engine == podman ]]; then
    native_outer_cmd=("${native_outer_privilege[@]}" podman)
  else
    native_outer_cmd=("${native_outer_privilege[@]}" env
      -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH
      -u DOCKER_API_VERSION -u DOCKER_CONFIG -u DOCKER_DEFAULT_PLATFORM -u DOCKER_CUSTOM_HEADERS
      docker --config "$directory/docker-client" --host unix:///var/run/docker.sock)
  fi
}

native_outer_attach() {
  # No preflight, discovery, creation, privilege escalation or renewable timer.
  # The caller's original privilege-aware timeout owns every attached command.
  local engine=$1 directory=$2
  native_outer_policy "$engine" || return 2
  [[ $directory == /* && -d $directory && ! -L $directory ]] || return 2
  native_outer_script_dir=${BASH_SOURCE[0]%/*}
  native_outer_directory=$directory
  native_outer_privilege=()
  native_outer_helper client-context "$directory" "$engine" || return 2
  native_outer_client "$engine" "$directory"
  if [[ $engine == podman ]]; then native_outer_cmd+=(--remote=false); fi
}

native_outer_command() {
  local seconds=$1
  shift
  [[ $seconds =~ ^[1-9][0-9]{0,2}$ ]] || return 2
  local timer
  timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || return 2
  case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) return 2 ;; esac
  if [[ ${native_outer_cmd[0]} == sudo ]]; then
    "${native_outer_cmd[@]:0:2}" "$timer" --signal=TERM --kill-after=2s "${seconds}s" "${native_outer_cmd[@]:2}" "$@"
  else
    /usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --signal=TERM --kill-after=2s "${seconds}s" "${native_outer_cmd[@]}" "$@"
  fi
}

native_outer_helper() {
  if [[ ${1:-} == network-preflight ]]; then
    [[ $# == 3 && $2 =~ ^[A-Za-z0-9-]{1,64}$ && $3 =~ ^[0-9a-f]{40}$ ]] || return 2
    native_outer_policy docker || return 2
    local key
    local -a context=()
    for key in GITHUB_ACTIONS RUNNER_ENVIRONMENT RUNNER_OS GITHUB_REF GITHUB_EVENT_NAME \
      GITHUB_REPOSITORY GITHUB_WORKFLOW_REF ImageOS ImageVersion DOCKER_HOST DOCKER_CONTEXT \
      DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION CONTAINER_HOST CONTAINER_CONNECTION \
      CONTAINER_SSHKEY PODMAN_CONNECTIONS_CONF; do context+=("$key=${!key-}"); done
    local timer
    timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || return 2
    case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) return 2 ;; esac
    "${native_outer_privilege[@]}" "$timer" --signal=TERM --kill-after=2s 8s \
      env "${context[@]}" "DOCKERLENS_NATIVE_CANDIDATE_SHA=${DOCKERLENS_NATIVE_CANDIDATE_SHA:-$3}" \
      python3 "$native_outer_script_dir/native-outer-observation.py" "$@"
    return "$?"
  fi
  local timer
  timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || return 2
  case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) return 2 ;; esac
  "${native_outer_privilege[@]}" "$timer" --signal=TERM --kill-after=2s 8s \
    python3 "$native_outer_script_dir/native-outer-observation.py" "$@"
}

native_outer_bridge_command() {
  local seconds=$1 key
  shift
  [[ $seconds =~ ^[1-9][0-9]{0,2}$ ]] || return 2
  local -a context=()
  for key in GITHUB_ACTIONS RUNNER_ENVIRONMENT RUNNER_OS GITHUB_REF GITHUB_EVENT_NAME \
    GITHUB_REPOSITORY GITHUB_WORKFLOW_REF ImageOS ImageVersion DOCKER_HOST DOCKER_CONTEXT \
    DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION CONTAINER_HOST CONTAINER_CONNECTION \
    CONTAINER_SSHKEY PODMAN_CONNECTIONS_CONF; do context+=("$key=${!key-}"); done
  # Preserve every ordinary caller's exact context contract. Only the fixed
  # profile argv shapes need these additional literal assignments; the
  # root helper still validates and binds the complete hosted/run context.
  local profile_context=0
  if [[ ${apparmor_profile:-} == github_runner_userns_v1 && $native_outer_engine == docker ]]; then
    if [[ ${1:-} == apparmor && ${3:-} == upstream-rootless && ${4:-} =~ ^[0-9a-f]{32}$ ]]; then
      case "${2:-}:$#" in prepare:7|load:4|verify:4|cleanup:4) profile_context=1 ;; esac
    elif [[ $# == 12 && $1 == create-daemon && $9 == upstream-rootless && ${12} =~ ^[0-9a-f]{32}$ &&
            ( ( $4 == io.dockerlens.native-run && $8 == /dockerlens-native ) ||
              ( $4 == io.boxferry.docker-core-run && $8 == /boxferry-core ) ) ]]; then
      profile_context=1
    fi
  fi
  if (( profile_context == 1 )); then
    for key in GITHUB_JOB GITHUB_RUN_ID GITHUB_RUN_ATTEMPT DOCKERLENS_NATIVE_CANDIDATE_SHA; do
      context+=("$key=${!key-}")
    done
  fi
  local timer
  timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || return 2
  case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) return 2 ;; esac
  "${native_outer_privilege[@]}" "$timer" --signal=TERM --kill-after=2s "${seconds}s" \
    env "${context[@]}" bash "$native_outer_script_dir/native-outer-command.sh" \
      --engine "$native_outer_engine" --directory "$native_outer_directory" "$@"
}

native_outer_apparmor() {
  # Only the fixed bridge invokes this under its original root-owned deadline.
  local operation=$1 lane=$2 nonce=$3
  shift 3
  [[ $native_outer_engine == docker && $lane == upstream-rootless && $nonce =~ ^[0-9a-f]{32}$ ]] || return 2
  local -a helper=(python3 -B "$native_outer_script_dir/native-runner-apparmor.py"
    "$operation" "$native_outer_directory" "$lane" "$nonce" "$@")
  # begin is used only in the creation function's command substitution. Remove
  # that subshell so TERM cannot orphan the helper and disarm the hard owner.
  if [[ $operation == begin ]]; then exec "${helper[@]}"; fi
  "${helper[@]}"
}

native_outer_apparmor_wait_owner() {
  # Profile bridge cancellation never resumes create or lets its direct
  # Bash exit cancel the original timeout's pending KILL. No new timer/group.
  trap '' HUP INT TERM
  while :; do sleep 1; done
}

native_outer_exact_container_query() {
  local kind=$1 identity=$2
  [[ $kind == id && $identity =~ ^[0-9a-f]{64}$ ||
     $kind == name && $identity =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || return 2
  native_outer_exact_query=(container ls -a --no-trunc --filter "$kind=$identity")
  if [[ $kind == id ]]; then
    native_outer_exact_query+=(--format "{{if eq .ID \"$identity\"}}present{{else}}other{{end}}")
  else
    native_outer_exact_query+=(--format "{{if eq .Names \"$identity\"}}present{{else}}other{{end}}")
  fi
}

native_outer_preflight_failure() {
  # Values below are closed labels, never raw status/native values or metadata.
  local group=$1 status=$2 category
  case $group in
    service-query|peer-observation|info-command|info-observation|version-query|version-format|runner-image|receipt-publication|store-path) ;;
    *) group=unclassified ;;
  esac
  case $status in
    2) category=refused ;;
    124) category=timeout ;;
    137) category=killed ;;
    130|143) category=cancelled ;;
    *) category=command ;;
  esac
  printf 'DOCKERLENS_NATIVE_OUTER_PREFLIGHT: group=%s category=%s\n' "$group" "$category" >&2
}

native_outer_preflight() {
  if [[ $native_outer_engine == podman ]]; then
    [[ $(native_outer_command 8 info --format '{{.Host.Security.Rootless}}') == false ]] || return 2
    native_outer_store_root=$(native_outer_command 8 info --format '{{.Store.GraphRoot}}') || return 2
  else
    # The explicit Unix peer must positively be a local root dockerd. CLI info
    # checks alone, remote contexts and absence of name=rootless do not suffice.
    local service
    local timer
    timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || {
      native_outer_preflight_failure service-query 2; return 2;
    }
    case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) native_outer_preflight_failure service-query 2; return 2 ;; esac
    service=$("${native_outer_privilege[@]}" "$timer" --signal=TERM --kill-after=2s 8s \
      systemctl show docker.service --property=MainPID --property=ActiveState --property=SubState 2>/dev/null) || {
      native_outer_preflight_failure service-query "$?"; return 2;
    }
    native_outer_peer_identity=$(native_outer_helper docker-peer /var/run/docker.sock "$service") || {
      native_outer_preflight_failure peer-observation "$?"; return 2;
    }
    native_outer_store_root=$(set -o pipefail
      (native_outer_command 8 info --format '{{json .}}' 2>/dev/null || {
        result=$?; native_outer_preflight_failure info-command "$result"; exit "$result";
      }) | native_outer_helper docker-info) || {
      native_outer_preflight_failure info-observation "$?"; return 2;
    }
    local versions
    versions=$(native_outer_command 8 version --format '{{.Client.Version}}|{{.Server.Version}}' 2>/dev/null) || {
      native_outer_preflight_failure version-query "$?"; return 2;
    }
    [[ $versions =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9_.-]+)?\|[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9_.-]+)?$ ]] || {
      native_outer_preflight_failure version-format 2; return 2;
    }
    local runner
    runner=$(native_outer_runner_identity) || {
      native_outer_preflight_failure runner-image 2; return 2;
    }
    printf '%s' "$native_outer_peer_identity" | native_outer_helper runtime-receipt \
      "$native_outer_directory/outer-runtime.json" "${versions%%|*}" "${versions#*|}" "$ImageVersion" "$native_outer_store_root" "$runner" || {
      native_outer_preflight_failure receipt-publication "$?"; return 2;
    }
    printf 'DOCKERLENS_NATIVE_OUTER: engine=docker client=%s server=%s rootful=true\n' "${versions%%|*}" "${versions#*|}" >&2
  fi
  [[ $native_outer_store_root == /* && $native_outer_store_root != / &&
     $native_outer_store_root != *$'\n'* && $native_outer_store_root != *$'\r'* ]] || {
    native_outer_preflight_failure store-path 2; return 2;
  }
}

native_outer_presence() {
  local kind=$1 identity=$2 directory=$3 mode=exists marker result=0 template filter
  local -a query
  [[ $kind =~ ^(container|network|volume)$ && $identity =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || return 2
  if [[ $native_outer_engine == podman ]]; then
    query=("$kind" exists "$identity")
  else
    mode=exact-list
    if [[ $kind != volume && $identity =~ ^[0-9a-f]{64}$ ]]; then
      filter="id=$identity"
      template="{{if eq .ID \"$identity\"}}present{{else}}other{{end}}"
    else
      # Network/volume name filters are broad matches, not the container-name
      # regex API. Independent formatter equality admits only the exact name.
      filter="name=$identity"
      if [[ $kind == container ]]; then
        template="{{if eq .Names \"$identity\"}}present{{else}}other{{end}}"
      else
        template="{{if eq .Name \"$identity\"}}present{{else}}other{{end}}"
      fi
    fi
    query=("$kind" ls)
    if [[ $kind == container ]]; then query+=(-a); fi
    if [[ $kind != volume ]]; then query+=(--no-trunc); fi
    query+=(--filter "$filter" --format "$template")
    if [[ $kind == container ]]; then
      native_outer_exact_container_query "${filter%%=*}" "$identity" || return 2
      query=("${native_outer_exact_query[@]}")
    fi
  fi
  # Same privilege and existing finite child/reap contract as canonical cleanup.
  local timer
  timer=$(/usr/bin/python3 -I "$native_outer_script_dir/native_gnu_timeout.py" --path) || return 2
  case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout) ;; *) return 2 ;; esac
  if [[ ${native_outer_cmd[0]} == sudo ]]; then
    marker=$(query_status=0
      sudo -n "$timer" --signal=TERM --kill-after=2s 8s python3 -I "$native_outer_script_dir/native-presence.py" \
        "$mode" "$directory" -- "${native_outer_cmd[@]:2}" "${query[@]}" 2>/dev/null || query_status=$?
      printf '\036'; exit "$query_status") || result=$?
  else
    marker=$(query_status=0
      "$timer" --signal=TERM --kill-after=2s 8s python3 -I "$native_outer_script_dir/native-presence.py" \
        "$mode" "$directory" -- "${native_outer_cmd[@]}" "${query[@]}" 2>/dev/null || query_status=$?
      printf '\036'; exit "$query_status") || result=$?
  fi
  case "$result:$marker" in
    $'0:present\n\036') return 0 ;;
    $'1:absent\n\036') return 1 ;;
    *) return 2 ;;
  esac
}

native_outer_observe() {
  local kind=$1 identity=$2
  shift 2
  [[ $kind =~ ^(container|network|volume)$ && $identity =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || return 2
  (set -o pipefail
    native_outer_command 8 "$kind" inspect --format '{{json .}}' "$identity" |
      native_outer_helper observe "$kind" "$native_outer_engine" "$@")
}

native_outer_snapshot() {
  local identity=$1 snapshot image
  shift
  if [[ $native_outer_engine == podman ]]; then
    native_outer_observe container "$identity" "$@"
    return
  fi
  snapshot=$(native_outer_observe container "$identity") || return 2
  image=$(printf '%s' "$snapshot" | native_outer_helper snapshot-image "$identity") || return 2
  (set -o pipefail
    native_outer_command 8 image inspect --format '{{json .}}' "$image" |
      native_outer_helper snapshot "$snapshot" "$@")
}

native_outer_binding() {
  local kind=$1 identity=$2 name=$3 owner_key=$4 run=$5
  (set -o pipefail
    native_outer_observe "$kind" "$identity" |
      native_outer_helper binding "$kind" "$identity" "$name" "$owner_key" "$run")
}

native_outer_daemon_binding() {
  local identity=$1 name=$2 owner=$3 run=$4 image=$5
  (set -o pipefail
    native_outer_snapshot "$identity" |
      native_outer_helper daemon-binding "$native_outer_engine" "$identity" "$name" "$owner" "$run" "$image")
}

native_outer_remove() {
  local identity=$1 name=$2 owner_key=$3 run=$4 directory=$5 state=0
  native_outer_binding container "$identity" "$name" "$owner_key" "$run" >/dev/null || return 2
  if [[ $native_outer_engine == docker ]]; then
    native_outer_command 8 rm --force "$identity" >/dev/null || return 2
  else
    native_outer_command 8 rm --force --time 0 "$identity" >/dev/null || return 2
  fi
  native_outer_presence container "$identity" "$directory" || state=$?
  (( state == 1 )) || return 2
  state=0
  native_outer_presence container "$name" "$directory" || state=$?
  (( state == 1 )) || return 2
}

native_outer_box_bootstrap() {
  # Only the closed create route supplies this guest program. These are the
  # packaged bytes reviewed at producer b01761c5e6f5f57259ace44c43323ef3ffcade02.
  cat <<'DOCKERLENS_BOX_BOOTSTRAP'
test "$$" = 1
test "$#" = 1
case "$1" in
  debian11-rootless)
    input=/etc/strukturpiloten/docker/daemon.json
    digest=72041117e9b2ca00740ac1678f028d92d9a39d7a6f0b62cc79692f9f222133c2 ;;
  upstream-rootless)
    input=/etc/systemd/user/docker.service
    digest=59b9e7454a976eff549509c3b72f237707633600d282717d37449b92f087c818 ;;
  *) exit 1 ;;
esac
test -f "$input"; test ! -L "$input"
test "$(readlink -f "$input")" = "$input"
test "$(stat -c '%u:%g:%h' "$input")" = 0:0:1
# Both producer recipes COPY these 0644 files. The user manager must
# be able to read the upstream unit before it can launch dockerd.
test "$(stat -c %a "$input")" = 644
printf '%s  %s\n' "$digest" "$input" | sha256sum -c --status
test "$(grep -Fo 'unix:///dockerlens-native/docker.sock' "$input" | wc -l)" -eq 1
test "$(grep -Fo 'unix:///boxferry-core/docker.sock' "$input" | wc -l)" -eq 0
out=$(mktemp "$input.XXXXXXXX")
trap 'rm -f -- "$out"' EXIT
sed 's|unix:///dockerlens-native/docker\.sock|unix:///boxferry-core/docker.sock|' "$input" >"$out"
chmod 0644 "$out"
mv -T -- "$out" "$input"
trap - EXIT
exec /usr/local/bin/start-conformance-systemd
DOCKERLENS_BOX_BOOTSTRAP
}

native_outer_create_daemon() {
  # A caller-held Bash map, not a serialized receipt/qualification authority.
  # Nothing is recovered from a saved context or discovered by resource name.
  local reference=$1 destination mount status=0 creation image_mode
  local -a limits=(--privileged --pids-limit=512 --memory=4g)
  [[ $reference =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $# -le 2 ]] || return 2
  local -n context=$reference
  [[ ${context[lane]} =~ ^(debian11|upstream)-(rootful|rootless)$ &&
     ${context[guest_dir]} =~ ^/(dockerlens-native|boxferry-core)$ &&
     ${context[name]} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ &&
     ${context[run]} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ &&
     ${context[network]} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ &&
     ${context[volume]} =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ &&
     ${context[owner_key]} =~ ^io\.(dockerlens\.native-run|boxferry\.docker-core-run)$ &&
     ${context[image]} =~ ^[A-Za-z0-9][A-Za-z0-9_./:-]+@sha256:[0-9a-f]{64}$ &&
     ${context[socket_dir]} == /* && ${context[log_path]} == /* ]] || return 2
  destination=/var/lib/docker
  if [[ ${context[lane]} == *-rootless ]]; then destination=/home/docker/.local/share/docker; fi
  image_mode=$(native_outer_fixture_image_mode "${context[lane]}" "${context[image]}" "${context[owner_key]}" "${context[guest_dir]}") || return 2
  if [[ $# == 2 ]]; then
    # Box holds the canonical selector and this reviewed helper separately.
    # This closed Paperless admission must match UPSTREAM_ROOTLESS_IMAGE.
    local paperless_image='ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless:v29.8.1@sha256:122e88f619ad4d808bea610d9742d281adf646387178b5840ea1b0045bd8bb8c'
    [[ $2 == paperless && $native_outer_engine == podman && $image_mode == rootless-systemd &&
       ${context[lane]} == upstream-rootless && ${context[image]} == "$paperless_image" &&
       ${context[owner_key]} == io.boxferry.docker-core-run && ${context[guest_dir]} == /boxferry-core &&
       -z ${context[apparmor_nonce]:-} &&
       -z ${GITHUB_ACTIONS:-}${GITHUB_WORKFLOW_REF:-}${GITHUB_RUN_ID:-}${GITHUB_RUN_ATTEMPT:-}${GITHUB_JOB:-} &&
       -z ${GITHUB_REPOSITORY:-}${GITHUB_REF:-}${GITHUB_EVENT_NAME:-}${RUNNER_ENVIRONMENT:-}${RUNNER_OS:-} &&
       -z ${ImageOS:-}${ImageVersion:-}${DOCKER_HOST:-}${DOCKER_CONTEXT:-} ]] || return 2
    local rootless
    rootless=$(native_outer_command 8 info --format '{{.Host.Security.Rootless}}') || return 2
    [[ $rootless == false ]] || return 2
    limits[-1]=--memory=8589934592
  fi
  local -a flags start
  flags=()
  start=(/usr/local/bin/start-dockerd "--host=unix://${context[guest_dir]}/docker.sock")
  if [[ $image_mode == rootless-systemd ]]; then
    if [[ ${context[owner_key]} == io.boxferry.docker-core-run ]]; then
      local box_run box_path network=podman bootstrap
      box_run=$(native_outer_box_run) || return 2
      if [[ $native_outer_engine == docker ]]; then network=bridge; fi
      [[ ${context[run]} == "$box_run" &&
         ${context[name]} == "bf-docker-core-$box_run" &&
         ${context[volume]} == "bf-docker-core-data-$box_run" &&
         ${context[network]} == "$network" &&
         ${context[socket_dir]} == "$native_outer_directory/socket" &&
         -d ${context[socket_dir]} && ! -L ${context[socket_dir]} &&
         ${context[log_path]} == "$native_outer_directory/outer.log" &&
         ! -e ${context[log_path]} && ! -L ${context[log_path]} ]] || return 2
      native_outer_box_image "${context[image]}" >/dev/null || return 2
      box_path=$(native_outer_box_volume_path "$box_run") || return 2
      local volume_suffix="/volumes/${context[volume]}/_data"
      [[ $box_path == *"$volume_suffix" && -n ${box_path%"$volume_suffix"} &&
         $(realpath -e -- "$box_path") == "$box_path" ]] || return 2
      native_outer_helper check-data "$box_path" "${box_path%"$volume_suffix"}" "${context[volume]}" rootless || return 2
      bootstrap=$(native_outer_box_bootstrap) || return 2
      start=(/bin/sh -ec "$bootstrap" boxferry-systemd "${context[lane]}")
    else
      [[ ${context[run]} =~ ^[A-Za-z0-9]{8}$ &&
         $native_outer_directory == */dockerlens-native."${context[run]}" &&
         ${context[name]} == "dl-native-${context[run]}" &&
         ${context[volume]} == "dl-native-data-${context[run]}" &&
         ${context[network]} == "dl-native-net-${context[run]}" &&
         ${context[socket_dir]} == "$native_outer_directory/socket" &&
         ${context[log_path]} == "$native_outer_directory/diagnostics/daemon.log" ]] || return 2
      # The image default owns native fixture initialization.
      start=()
    fi
    flags+=(--user=0:0 --cgroupns=private --stop-signal=SIGRTMIN+3)
    if [[ $native_outer_engine == podman ]]; then flags+=(--systemd=always); fi
  fi
  # PIDs27 uses a reader-domain monotonic deadline for the nested workers.
  # Docker 29.5+ creates private time namespaces unless the fixture disables it.
  if [[ ${context[lane]} == upstream-rootful && ${context[owner_key]} == io.dockerlens.native-run &&
        ${context[guest_dir]} == /dockerlens-native ]]; then
    start+=(--feature time-namespaces=false)
  fi
  # A nested cgroupfs runtime can enable only threaded controllers when
  # the private outer still has direct tasks. Move the sole owned startup
  # process below that root before launching the daemon and its helpers.
  if [[ ${context[lane]} =~ ^(debian11|upstream)-rootful$ && ${context[owner_key]} == io.dockerlens.native-run &&
        ${context[guest_dir]} == /dockerlens-native ]]; then
    local domain_bootstrap
    domain_bootstrap=$(cat <<'DOCKERLENS_DOMAIN_BOOTSTRAP'
set -eu
LC_ALL=C; export LC_ALL
test "$$" = 1
case "$#" in
  2) : ;;
  4) test "$3" = --feature; test "$4" = time-namespaces=false ;;
  *) exit 1 ;;
esac
test "$1" = /usr/local/bin/start-dockerd
test "$2" = --host=unix:///dockerlens-native/docker.sock
root=/sys/fs/cgroup
scope=$root/init.scope
# Verify the fresh fixture's exact private cgroup2 mount and limits before writing.
test "$(readlink -f "$root")" = "$root"
# The pinned Alpine BusyBox names this filesystem UNKNOWN; bind its magic.
test "$(stat -f -c %t "$root")" = 63677270
awk '$5=="/sys/fs/cgroup" {
  for(i=7;i<=NF;i++) if($i=="-"&&$(i+1)=="cgroup2"&&$4=="/") n++
} END{exit n!=1}' /proc/self/mountinfo
IFS= read -r membership </proc/1/cgroup
test "$membership" = 0::/
IFS= read -r kind <"$root/cgroup.type"
test "$kind" = domain
IFS= read -r memory <"$root/memory.max"
test "$memory" = 4294967296
IFS= read -r pids <"$root/pids.max"
test "$pids" = 512
IFS= read -r controllers <"$root/cgroup.controllers"
case " $controllers " in *" memory "*) :;; *) exit 1;; esac
# An empty kernel controller mask has no terminating newline.
delegated=$(head -c 257 "$root/cgroup.subtree_control")
test -z "$delegated"
{
  IFS= read -r pid
  test "$pid" = "$$"
  extra=
  if IFS= read -r extra || test -n "$extra"; then
    exit 1
  fi
} <"$root/cgroup.procs"
test ! -e "$scope"; test ! -L "$scope"
mkdir "$scope"
printf '%s\n' "$$" >"$scope/cgroup.procs"
IFS= read -r membership </proc/1/cgroup
test "$membership" = 0::/init.scope
members=$(head -c 257 "$root/cgroup.procs")
test -z "$members"
printf '+memory\n' >"$root/cgroup.subtree_control"
IFS= read -r delegated <"$root/cgroup.subtree_control"
test "$delegated" = memory
exec "$@"
DOCKERLENS_DOMAIN_BOOTSTRAP
)
    flags+=(--cgroupns=private)
    start=(/bin/sh -c "$domain_bootstrap" dl-native-domain "${start[@]}")
  fi
  if [[ ${context[lane]} == debian11-rootless ]]; then
    flags+=(--oom-score-adj=0 --security-opt apparmor=unconfined)
    if [[ $image_mode != rootless-systemd ]]; then start+=(--storage-driver=vfs); fi
  fi
  if [[ -n ${context[apparmor_nonce]:-} ]]; then
    [[ $native_outer_engine == docker && ${context[lane]} == upstream-rootless &&
       ${context[apparmor_nonce]} =~ ^[0-9a-f]{32}$ ]] || return 2
    local profile profile_pattern
    case "${context[owner_key]}:${context[guest_dir]}" in
      io.dockerlens.native-run:/dockerlens-native)
        profile_pattern='^dockerlens-127-upstream-rootless-[1-9][0-9]{0,19}-[1-9][0-9]{0,19}-[0-9a-f]{32}$' ;;
      io.boxferry.docker-core-run:/boxferry-core)
        [[ $native_outer_directory =~ ^/tmp/boxferry-docker-core\.[A-Za-z0-9]{8}$ &&
           ${context[run]} == "${native_outer_directory##*.}" &&
           ${context[name]} == "bf-docker-core-${context[run]}" &&
           ${context[socket_dir]} == "$native_outer_directory/socket" ]] || return 2
        profile_pattern='^boxferry-343-upstream-rootless-[1-9][0-9]{0,19}-[1-9][0-9]{0,19}-[0-9a-f]{32}$' ;;
      *) return 2 ;;
    esac
    profile=$(native_outer_apparmor begin "${context[lane]}" "${context[apparmor_nonce]}" \
      "${context[name]}" "${context[run]}" "${context[image]}") || return $?
    [[ $profile =~ $profile_pattern ]] || return 2
    flags+=(--security-opt "apparmor=$profile")
  fi
  mount="${context[volume]}:$destination"
  # DockerLens memory30 confines swap to its owned outer, including privileged
  # Podman where the ordinary memory-swap option can be ignored. Consumers with
  # another owner/guest contract retain their existing configuration.
  if [[ ${context[owner_key]} == io.dockerlens.native-run &&
        ${context[guest_dir]} == /dockerlens-native ]]; then
    if [[ $native_outer_engine == podman ]]; then
      flags+=(--cgroup-conf=memory.swap.max=0)
    else
      flags+=(--memory-swap=4g)
    fi
  fi
  if [[ $native_outer_engine == podman ]]; then
    if [[ $image_mode == rootless-systemd ]]; then
      # Skip image data copy-up and UID0 :U for the already prepared volume.
      mount+=:nocopy
    else
      mount+=:U
    fi
    if [[ ${context[lane]} == debian11-rootless ]]; then mount+=,suid,dev; fi
    flags+=(--image-volume=ignore --log-driver=k8s-file --log-opt "path=${context[log_path]}" --log-opt max-size=1048576)
  else
    flags+=(--cpu-period=100000 --cpu-quota=200000 --log-driver=json-file --log-opt max-size=1m --log-opt max-file=1)
  fi
  if [[ $native_outer_engine == podman ]]; then flags+=(--cpus=2); fi
  local cidfile="$native_outer_directory/outer-create.cid"
  [[ ! -e $cidfile && ! -L $cidfile ]] || return 2
  native_outer_command 120 run --pull=never -d --name "${context[name]}" \
    --cidfile "$cidfile" \
    --label "${context[owner_key]}=${context[run]}" --network "${context[network]}" \
    "${limits[@]}" "${flags[@]}" \
    --volume "$mount" --volume "${context[socket_dir]}:${context[guest_dir]}" \
    "${context[image]}" "${start[@]}" >/dev/null || status=$?
  # The fixed bridge's ORIGINAL caller-owned 120s deadline includes this read.
  # No appended helper timer or retry may renew that invocation after run ends.
  creation=$(python3 "$native_outer_script_dir/native-outer-observation.py" created-cid "$cidfile") || {
    if (( status != 0 )); then return "$status"; else return 2; fi
  }
  if [[ -n ${context[apparmor_nonce]:-} ]]; then
    local binding_status=0
    native_outer_apparmor created "${context[lane]}" "${context[apparmor_nonce]}" "$creation" || binding_status=$?
    if (( status == 0 && binding_status != 0 )); then status=$binding_status; fi
  fi
  printf '%s\n' "$creation"
  return "$status"
}

native_outer_prepare_data() {
  local image=$1 mode=$2 volume=$3 path=$4 root=$5 image_mode=${6:-$2}
  if [[ $# == 5 ]] && native_outer_systemd_fixture_lane "$image" >/dev/null; then
    local run bound_path
    run=$(native_outer_box_run) || return 2
    [[ $mode == rootless && $volume == "bf-docker-core-data-$run" &&
       $root == /* && $root != / && $path == "${root%/}/volumes/$volume/_data" ]] || return 2
    bound_path=$(native_outer_box_volume_path "$run") || return 2
    [[ $path == "$bound_path" && $(realpath -e -- "$path") == "$path" ]] || return 2
    native_outer_box_image "$image" >/dev/null || return 2
    native_outer_helper prepare-data "$path" "$root" "$volume" "$mode"
    return
  fi
  if [[ $image_mode == rootless-systemd ]]; then
    [[ $mode == rootless && $volume =~ ^dl-native-data-[A-Za-z0-9]{8}$ ]] || return 2
  elif [[ $native_outer_engine != docker ]]; then
    return 0
  fi
  (set -o pipefail
    native_outer_command 8 image inspect --format '{{json .Config}}' "$image" |
      native_outer_helper image-config "$image_mode" >/dev/null) || return 2
  native_outer_helper prepare-data "$path" "$root" "$volume" "$mode"
}

native_outer_check_mounts() {
  local identity=$1 volume=$2 mode=$3 socket_dir=$4 guest=$5 destination=/var/lib/docker
  local root=${6:-$native_outer_store_root}
  if [[ $mode == rootless ]]; then destination=/home/docker/.local/share/docker; fi
  (set -o pipefail
    native_outer_observe container "$identity" |
      native_outer_helper mounts "$volume" "$destination" "$socket_dir" "$guest" \
        "${root%/}/volumes/$volume/_data")
}
