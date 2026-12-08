# Read a bounded tail from the already-open status descriptor after the
# legacy first Uid row. A sentinel LF distinguishes EOF from a partial row.
status_tail_fields() {
  tail_limit=$((16384 - $2))
  {
    if head -c "$((tail_limit + 1))"; then
      printf '\n0\n'
    else
      printf '\n1\n'
    fi
  } | LC_ALL=C awk -v rows="$1" -v limit="$tail_limit" '
    NR > 2 {
      rows++
      bytes += length(older) + 1
      if (older ~ /^[ \t]*Name:([ \t]|$)/) name = 1
      if (older ~ /^[ \t]*(State|Uid):([ \t]|$)/) fields = 1
      if (index(older, sprintf("%c", 0))) invalid = 1
    }
    { older = last; last = $0 }
    END {
      if (NR < 2 || last != "0" || older != "" || invalid ||
          rows > 96 || bytes > limit) exit 1
      print name ? "name" : fields ? "other" : "none"
    }'
}

count=0; effective=
observe=0
if [ "${1-}" = port-observe-v1 ]; then
  observe=1
  seen=0; complete=0; incomplete=0; race=0; changed_counted=0
fi
for status in /proc/[0-9]*/status; do
  [ -f "$status" ] || continue
  IFS= read -r comm < "${status%/status}/comm" || continue
  [ "$comm" = dockerd ] || continue
  name= state= uid=
  have_uid=0
  if [ "$observe" = 1 ]; then
    seen=$((seen + 1))
    if [ "$seen" -gt 8 ]; then observe=0; fi
    names=0; states=0
    exact_name=0; other_name=0; valid_uid=0; rows=0; prefix_fields=0; tail_fields=none
  fi
  {
    while read -r key first second rest; do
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
        tail_fields=$(status_tail_fields "$rows" "$prefix_fields" 2>/dev/null) || observe=0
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
  if [ "$complete" -ge 2 ]; then complete=many; fi
  if [ "$incomplete" -gt 0 ]; then incomplete=1; fi
  printf 'P1 complete=%s incomplete=%s race=%s\n' "$complete" "$incomplete" "$race"
fi
