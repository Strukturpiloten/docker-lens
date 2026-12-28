status_identity_label='^[ \t]*(Pid|Tgid|PPid):'

# Read a bounded tail from the already-open status descriptor after the
# legacy first Uid row. A sentinel LF distinguishes EOF from a partial row.
status_tail_fields() {
  tail_limit=$((16384 - $2 - $3))
  tail_buffer=${4-}
  [ "${#tail_buffer}" -le "$tail_limit" ] || return 1
  {
    printf '%s' "$tail_buffer"
    if head -c "$((tail_limit + 1 - ${#tail_buffer}))"; then
      printf '\n0\n'
    else
      printf '\n1\n'
    fi
  } | LC_ALL=C awk -v rows="$1" -v limit="$tail_limit" \
      -v identity_label="$status_identity_label" -v scope_pid="${5-}" '
    # Only the existing complete tail is inspected. A namespace row is
    # optional, but a second or noncanonical label makes the depth unavailable.
    function namespace_row(line,    label,fields,n,i) {
      if (line !~ /^[[:space:]]*NS(tgid|pid)(:|[[:space:]]|$)/) return
      if (!match(line,/^NS(tgid|pid):/)) {
        ns_bad=1; return
      }
      label=substr(line,1,RLENGTH)
      if (++ns_seen[label]!=1) {
        ns_bad=1; return
      }
      line=substr(line,RLENGTH+1)
      if (line !~ /^(\t[1-9][0-9]*)+$/) {
        ns_bad=1; return
      }
      n=split(substr(line,2), fields, "\t")
      if (!n || n>33 || "p" fields[1]!="p" scope_pid) {
        ns_bad=1; return
      }
      for (i=1;i<=n;i++)
        if (length(fields[i])>10 || (length(fields[i])==10 && "p" fields[i]>"p2147483647")) {
          ns_bad=1; return
        }
      ns_values[label]=line; depth=n
    }
    NR > 2 {
      rows++
      bytes += length(older) + 1
      if (older ~ /^[ \t]*Name:([ \t]|$)/) name = 1
      if (older ~ /^[ \t]*(State|Uid):([ \t]|$)/) fields = 1
      if (older ~ identity_label) identity = 1
      if (index(older, sprintf("%c", 0))) invalid = 1
      if (scope_pid != "") namespace_row(older)
    }
    { older = last; last = $0 }
    END {
      if (NR < 2 || last != "0" || older != "" || invalid ||
          rows > 96 || bytes > limit) exit 1
      prefix=(name ? "name" : fields ? "other" : "none") ":" (identity ? 1 : 0)
      if (scope_pid == "") print prefix
      else print prefix ":" (!ns_bad && ns_seen["NStgid:"] == 1 && ns_seen["NSpid:"] == 1 &&
                            ns_values["NStgid:"] == ns_values["NSpid:"] ? depth : "-")
    }'
}

# Inspect raw bytes once, before the shell's read can discard NULs. Retain the
# bounded bytes for primary replay, including a partial final line. The final
# two bytes describe possible continuation (F/E) and raw framing (V/I).
port_status_prefix() {
  {
    if head -c 1024; then printf '\n0\n'; else printf '\n1\n'; fi
  } | LC_ALL=C awk -v identity_label="$status_identity_label" '
    function inspect(line) {
      bytes += length(line)
      if (line ~ /[^\t -~]/) invalid = 1
      gsub(sprintf("%c", 0), "", line)
      return line
    }
    NR > 2 {
      # Recognize the label before checking its delimiter. A split last
      # line is checked only after replay joins it to the remaining bytes.
      if (match(older, identity_label)) {
        value = substr(older, RLENGTH + 1)
        if (older ~ /^[ \t]/ || value !~ /^\t[0-9]+$/) invalid = 1
      }
      print inspect(older); bytes++
    }
    { older = last; last = $0 }
    END {
      if (NR < 2 || last !~ /^[01]$/) exit 1
      older = inspect(older)
      printf "%s%s%s", older, (bytes >= 1024 || last == "1") ? "F" : "E",
          (invalid || last == "1") ? "I" : "V"
    }'
}

# Read complete buffered lines with the same shell IFS and literal backslash
# behavior as the original loop. Across the cap, finish a split line from the
# same open descriptor and hand subsequent lines back to legacy read.
port_status_read() {
  case "$status_buffer" in
    *"$status_lf"*)
      status_row=${status_buffer%%"$status_lf"*}
      status_buffer=${status_buffer#*"$status_lf"}
      complete_line=1 ;;
    *)
      status_row=$status_buffer
      status_buffer=
      replay_status=0
      complete_line=0
      if [ "$status_continue" = F ]; then
        observe=0
        if IFS= read -r continuation; then complete_line=1; fi
        status_row=$status_row$continuation
      fi ;;
  esac
  read -r key first second rest <<EOF
$status_row
EOF
  [ "$complete_line" = 1 ]
}

# The supplemental UID must come from a complete kernel-formatted Uid row.
# Leave the legacy second-field parsing unchanged even when this check refuses.
port_status_effective() {
  case "$rest" in *"$status_tab"*) ;; *) return 1 ;; esac
  saved_uid=${rest%%"$status_tab"*}
  fs_uid=${rest#*"$status_tab"}
  [ "$status_row" = "Uid:$status_tab$first$status_tab$second$status_tab$saved_uid$status_tab$fs_uid" ] || return 1
  for component_uid in "$first" "$second" "$saved_uid" "$fs_uid"; do
    case "$component_uid" in ''|*[!0123456789]*) return 1 ;; esac
    [ "${#component_uid}" -le 10 ] && [ "$component_uid" -le 4294967295 ] 2>/dev/null || return 1
  done
}

# Sample only the current numbered guest-proc entry. Return a closed name/state
# category and numeric keys to the caller's private shell, never the raw record.
port_stat_sample() {
  {
    if head -c 1025 < "$1"; then
      printf '\n0\n'
    else
      printf '\n1\n'
    fi
  } 2>/dev/null | LC_ALL=C awk -v pid="$2" '
    NR == 1 { raw = $0 }
    NR == 2 { if ($0 != "") invalid = 1 }
    NR == 3 { if ($0 != "0") invalid = 1 }
    END {
      if (NR != 3 || invalid || length(raw) >= 1024 ||
          pid !~ /^[1-9][0-9]*$/ || length(pid) > 10 ||
          (length(pid) == 10 && "p" pid > "p4294967295") ||
          substr(raw, 1, length(pid) + 2) != pid " (") exit 1
      sub(/^[0-9]+ \(/, "", raw)
      fields = raw
      sub(/^.*\) /, "", fields)
      name = substr(raw, 1, length(raw) - length(fields) - 2)
      if (name !~ /^[[:print:]]+$/ || length(name) > 15 ||
          split(fields, field, " ") != 50 ||
          field[1] !~ /^[RSDTtIPWZXx]$/ ||
          field[2] !~ /^(0|[1-9][0-9]*)$/ || length(field[2]) > 10 ||
          (length(field[2]) == 10 && "p" field[2] > "p4294967295") ||
          field[20] !~ /^(0|[1-9][0-9]*)$/ || length(field[20]) > 20 ||
          (length(field[20]) == 20 && "t" field[20] > "t18446744073709551615")) exit 1
      for (i = 2; i <= 50; i++) if (field[i] !~ /^-?[0-9]+$/) exit 1
      if ("p" field[2] == "p" pid) exit 1
      life = field[1] ~ /^[ZXx]$/ ? "terminal" : name == "dockerd" ? "matching" : "other"
      print field[2] ":" field[20] ":" life
    }'
}

# A missing or unreadable readback is uncertainty, not a measured transition.
# Comparing only the admitted records avoids a second process discovery scan.
port_identity_summary() {
  relation=unavailable; lifetime=stable; coherent=1; observed_change=0
  pairs=; aggregate=
  for sample in $samples; do
    depth=${sample##*:}; sample=${sample%:*}
    sampled_uid=${sample##*:}; sample=${sample%:*}
    pid=${sample%%:*}; initial=${sample#*:}
    current=$(port_stat_sample "$proc_root/$pid/stat" "$pid") || {
      lifetime=unavailable; coherent=0; continue
    }
    if [ "${current#*:}" != "${initial#*:}" ]; then
      observed_change=1
      coherent=0
    elif [ "$current" != "$initial" ]; then
      coherent=0
    else
      pairs="$pairs $pid:$initial:$sampled_uid:$depth"
    fi
  done
  if [ "$observed_change" = 1 ]; then lifetime=changed; fi
  if [ "$coherent" = 1 ]; then
    aggregate=$(printf '%s\n' "$pairs" | LC_ALL=C awk -v counted="$counted_observe" '
      { for (i = 1; i <= NF; i++) {
          split($i, pair, ":")
          parent["p" pair[1]] = "p" pair[2]
          start["p" pair[1]] = pair[3]
          if (!counted) continue
          # This is the UID of this status sample, independent of the last
          # value retained in primary output. Normalize the u32 for equality.
          if (pair[5]=="-") unknown_uid=1
          uid=pair[5]+0
          if (i==1) first_uid=uid
          if (uid!=first_uid) mixed_uid=1
          if (uid==1000) expected_uid=1
          if (i==1) first_depth=pair[6]
          if (pair[6]=="-") unknown_depth=1
          else if (pair[6]!=first_depth) mixed_depth=1
        }
      }
      END {
        for (pid in start) {
          steps = 0
          for (child = pid; parent[child] in start; child = parent[child]) {
            # Compare decimal stamps as strings, without awk number rounding.
            older = start[parent[child]]
            younger = start[child]
            if (++steps >= 8 || length(older) > length(younger) ||
                (length(older) == length(younger) && "t" older > "t" younger))
              exit 1
            direct = 1
          }
        }
        uids=mixed_uid ? (expected_uid ? "mf" : "mo") : (expected_uid ? "fo" : "so")
        depths=unknown_depth ? "na" : mixed_depth ? "mx" : first_depth==1 ? "bo" : "un"
        rel=direct ? "direct" : "none"
        print rel (!counted || unknown_uid ? "" : ":" uids "-" depths)
      }') || aggregate=
    if [ -n "$aggregate" ]; then relation=${aggregate%%:*}; fi
  fi
  # P3 replaces the 16-byte peer=unavailable field with a 16-byte
  # counted field, including six literal dots. The caller restores P2.
  case "$aggregate" in
    *:*)
      printf 'P3 complete=many incomplete=0 race=0 relation=%s lifetime=stable set1=%s......\n' \
        "$relation" "${aggregate#*:}" ;;
    *)
      printf 'P2 complete=many incomplete=0 race=0 relation=%s lifetime=%s peer=unavailable\n' \
        "$relation" "$lifetime" ;;
  esac
}

count=0; effective=
observe=0; identity_observe=0; counted_observe=0; reserve=0
case "${1-}" in
  port-observe-v2|port-observe-v3)
    if [ "$1" = port-observe-v3 ]; then counted_observe=1; fi
    identity_observe=1
    status_lf='
'
    status_tab='	'
    # Reserve both raw stat reads from the existing parsed-prefix/raw-tail
    # allowance. Each head takes at most its cap, including overflow detection.
    reserve=2050 ;;
esac
if [ "${1-}" = port-observe-v1 ] || [ "$identity_observe" = 1 ]; then
  observe=1
  seen=0; complete=0; incomplete=0; race=0; changed_counted=0
  samples=; sampled=0
fi
for status in /proc/[0-9]*/status; do
  [ -f "$status" ] || continue
  IFS= read -r comm < "${status%/status}/comm" || continue
  [ "$comm" = dockerd ] || continue
  name= state= uid=
  have_uid=0
  replay_status=0; status_buffer=
  if [ "$observe" = 1 ]; then
    seen=$((seen + 1))
    if [ "$seen" -gt 8 ]; then observe=0; fi
    names=0; states=0
    exact_name=0; other_name=0; valid_uid=0; rows=0; prefix_fields=0; tail_fields=none
  fi
  if [ "$observe" = 1 ] && [ "$identity_observe" = 1 ]; then
    proc_dir=${status%/status}
    proc_root=${proc_dir%/*}
    path_pid=${proc_dir##*/}
    initial=$(port_stat_sample "$proc_dir/stat" "$path_pid") || initial=
    status_pid= status_tgid= status_ppid= identity_fields=0
    tail_identity=0; prefix_scope=0; sample_depth=-; sample_uid=-
  fi
  {
    if [ "$observe" = 1 ] && [ "$identity_observe" = 1 ]; then
      if command -v head >/dev/null && command -v awk >/dev/null; then
        snapshot=$(port_status_prefix 2>/dev/null) || exit 1
        status_buffer=${snapshot%??}
        framing=${snapshot#"$status_buffer"}
        case "$framing" in EV|EI|FV|FI) ;; *) exit 1 ;; esac
        status_continue=${framing%?}
        snapshot_bytes=${#status_buffer}
        replay_status=1
        if [ "${framing#?}" != V ]; then observe=0; fi
      else
        observe=0
      fi
    fi
    while
      if [ "$replay_status" = 1 ]; then
        port_status_read
      else
        read -r key first second rest
      fi
    do
      case "$key" in
        Name:) name=$first ;;
        State:) state=$first ;;
        Uid:) uid=$second; have_uid=1 ;;
      esac
      # The required prefix follows the legacy read and field splitting.
      # Its accounting measures parsed fields, never raw bytes already read.
      if [ "$observe" = 1 ]; then
        rows=$((rows + 1))
        prefix_fields=$((prefix_fields + ${#key} + ${#first} + ${#second} + ${#rest}))
        if [ "$rows" -gt 96 ] || [ "$prefix_fields" -gt 16384 ]; then
          observe=0
        else
          if [ "$identity_observe" = 1 ]; then
            case "$key" in
              NSpid|NStgid|NSpid:*|NStgid:*) prefix_scope=1 ;;
              Uid:) if [ "$counted_observe" = 1 ] && port_status_effective; then sample_uid=$second; fi ;;
              Pid:|Tgid:|PPid:)
                case "$key" in
                  Pid:) status_pid=$first ;;
                  Tgid:) status_tgid=$first ;;
                  PPid:) status_ppid=$first ;;
                esac
                # Once each, no surplus fields. A duplicate or missing member
                # cannot validate a sample against its path and stat record.
                if [ -n "$first" ] && [ "$status_row" = "$key$status_tab$first" ]; then
                  identity_fields=$((identity_fields + 1))
                else
                  identity_fields=4
                fi ;;
            esac
          fi
          case "$key" in
            Name:)
              names=$((names + 1))
              if [ "$first" = dockerd ] && [ -z "$second$rest" ]; then
                exact_name=1
              elif [ -n "$first" ]; then
                other_name=1
              fi ;;
            State:) states=$((states + 1)) ;;
            Uid:)
              case "$second" in
                ''|*[!0123456789]*) ;;
                *)
                  # Abstain if our decimal check cannot establish a u32 value.
                  if [ "${#second}" -le 10 ] && [ "$second" -le 4294967295 ] 2>/dev/null; then
                    valid_uid=1
                  fi ;;
              esac ;;
          esac
        fi
      fi
      if [ "$have_uid" = 1 ]; then break; fi
    done
    if [ "$observe" = 1 ]; then
      if [ "$have_uid" = 1 ]; then
        if [ "$identity_observe" = 1 ]; then
          prefix_fields=$((snapshot_bytes - ${#status_buffer}))
        fi
        if [ "$prefix_fields" -le "$((16384 - reserve))" ]; then
          if [ "$counted_observe" = 1 ] && [ "$prefix_scope" = 0 ]; then
            tail=$(status_tail_fields "$rows" "$prefix_fields" "$reserve" "$status_buffer" "$path_pid" 2>/dev/null) || observe=0
            tail_fields=${tail%%:*}
            tail_data=${tail#*:}
            tail_identity=${tail_data%%:*}
            sample_depth=${tail_data#*:}
          else
            tail=$(status_tail_fields "$rows" "$prefix_fields" "$reserve" "$status_buffer" 2>/dev/null) || observe=0
            tail_fields=${tail%:*}
            tail_identity=${tail##*:}
          fi
        else
          observe=0
        fi
        if [ "$tail_fields" = name ] && [ "$names" = 0 ]; then
          # The tail marks a Name field without classifying its value.
          # Without a prefix Name, it cannot support the race classification.
          observe=0
        fi
      elif [ -n "$key$first$second$rest" ]; then
        # The legacy scanner ignores an unterminated partial read. It
        # cannot support optional framing or completeness.
        observe=0
      fi
    fi
  } < "$status"
  if [ "$observe" = 1 ] && [ "$names" = 1 ] && [ "$other_name" = 1 ] &&
     [ "$tail_fields" != name ]; then
    race=1
  fi
  case "$name:$state" in
    dockerd:Z|dockerd:X|dockerd:x) continue ;;
    dockerd:) uid= ;;
    dockerd:*) ;;
    :*) uid= ;;
    *) continue ;;
  esac
  count=$((count + 1))
  effective=$uid
  if [ "$observe" = 1 ]; then
    if [ "$names" = 1 ] && [ "$states" = 1 ] && [ "$valid_uid" = 1 ] &&
       [ "$tail_fields" = none ] && [ -n "$uid" ]; then
      case "$state" in
        R|S|D|T|t|I|P|W)
          if [ "$name" = dockerd ] && [ "$exact_name" = 1 ]; then
            complete=$((complete + 1))
              if [ "$identity_observe" = 1 ] && [ "$identity_fields" = 3 ] &&
                 [ "$tail_identity" = 0 ] && [ "$status_pid" = "$path_pid" ] &&
                 [ "$status_tgid" = "$path_pid" ] && [ "$status_ppid" = "${initial%%:*}" ] &&
                 [ "${initial##*:}" = matching ]; then
                samples="$samples $path_pid:$initial:$sample_uid:$sample_depth"
                sampled=$((sampled + 1))
              fi
          elif [ "$other_name" = 1 ]; then
            changed_counted=$((changed_counted + 1))
          else
            incomplete=$((incomplete + 1))
          fi ;;
        *) incomplete=$((incomplete + 1)) ;;
      esac
    else
      incomplete=$((incomplete + 1))
    fi
  fi
done
printf '%s:%s\n' "$count" "$effective"
if [ "$observe" = 1 ] && [ "$count" -ge 2 ] &&
   [ "$((complete + incomplete + changed_counted))" = "$count" ]; then
  if [ "$identity_observe" = 1 ] && [ "$complete" = "$count" ] && [ "$race" = 0 ]; then
    if [ "$sampled" = "$count" ]; then
      port_identity_summary
    else
      printf 'P2 complete=many incomplete=0 race=0 relation=unavailable lifetime=unavailable peer=unavailable\n'
    fi
    exit 0
  fi
  if [ "$complete" -ge 2 ]; then complete=many; fi
  if [ "$incomplete" -gt 0 ]; then incomplete=1; fi
  printf 'P1 complete=%s incomplete=%s race=%s\n' "$complete" "$incomplete" "$race"
fi
