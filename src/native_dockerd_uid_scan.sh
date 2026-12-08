count=0; effective=
for status in /proc/[0-9]*/status; do
  [ -f "$status" ] || continue
  IFS= read -r comm < "${status%/status}/comm" || continue
  [ "$comm" = dockerd ] || continue
  name= state= uid=
  while read -r key first second rest; do
    case "$key" in
      Name:) name=$first ;;
      State:) state=$first ;;
      Uid:) uid=$second; break ;;
    esac
  done < "$status"
  case "$name:$state" in
    dockerd:Z|dockerd:X|dockerd:x) continue ;;
    dockerd:) uid= ;;
    dockerd:*) ;;
    :*) uid= ;;
    *) continue ;;
  esac
  count=$((count + 1))
  effective=$uid
done
printf '%s:%s\n' "$count" "$effective"
