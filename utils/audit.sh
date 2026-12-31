audit_emit() {
  local status=$1 field LC_ALL=C
  shift
  printf '%s' "$status"
  for field in "$@"; do
    printf '\t%s' "${field//[[:cntrl:]]/}"
  done
  printf '\n'
}

audit_execute() {
  local label=$1 workspace=$2/$1 name=$3 floor=$4
  mkdir -- "$workspace" || return 2
  case $label in
    CNAME|NS|MX) dns_begin "$workspace" ;;
  esac
  case $label in
    CNAME) cname_check "$workspace" "$name" ;;
    NS) ns_check "$workspace" "$name" "$floor" ;;
    MX) mx_check "$workspace" "$name" ;;
    CERT) cert_check "$workspace" "$name" "$6" ;;
    RDAP) rdap_check "$workspace" "$floor" "$5" "$6" ;;
  esac
}

audit_collect() {
  local workspace=$1 name=$2 floor=$3 cache=$4 now=$5 label output index=0
  local result_pattern=$'^(PASS|WARN|FAIL|UNKNOWN|N/A)\t.+$'
  local -a pids
  shift 5
  for label in "$@"; do
    (audit_execute "$label" "$workspace" "$name" "$floor" "$cache" "$now") > "$workspace/$label.result" &
    pids[index]=$!
    index=$((index + 1))
  done
  index=0
  for label in "$@"; do
    if wait "${pids[index]}" && output=$(cat "$workspace/$label.result") &&
      [[ $output =~ $result_pattern && $output != *$'\n'* ]]; then
      printf '%s\n' "$output"
    else
      printf '%s audit did not produce a valid result.\n' "$label" >&2
      audit_emit UNKNOWN "$name" 'audit result unavailable'
    fi
    index=$((index + 1))
  done
}

audit_print_status() {
  local status=$1 width=$2 color='' display=${3-$1}
  if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
    case $status in
      PASS) color=32 ;;
      WARN) color=33 ;;
      FAIL) color=31 ;;
    esac
  fi
  if [[ -n $color ]]; then
    printf '\033[%sm%-*s\033[0m' "$color" "$width" "$display"
  else
    printf '%-*s' "$width" "$display"
  fi
}

audit_summary() {
  local domain=$1 label status scope reason extra_line i result=0 separate=0
  local -a details
  shift
  for label in "$@"; do
    if ! IFS=$'\t' read -r status scope reason extra_line || [[ -z $reason ]]; then
      status=UNKNOWN scope=$domain reason='result unavailable' extra_line=''
    fi
    case $status in
      FAIL|WARN) result=1 ;;
      PASS|N/A) ;;
      *) status=UNKNOWN
         if (( result == 0 )); then result=3; fi ;;
    esac

    if (( separate )); then printf '\n'; fi
    audit_print_status "$status" 0 "$label"
    printf ' %s\n' "$reason"
    if [[ $scope != "$domain" && $scope != "$label" ]]; then
      extra_line="Target: $scope${extra_line:+$'\t'$extra_line}"
    fi
    IFS=$'\t' read -r -a details <<< "$extra_line"
    separate=${#details[@]}
    for i in "${!details[@]}"; do
      if (( i + 1 == ${#details[@]} )); then
        printf '└─ %s\n' "${details[i]}"
      else
        printf '├─ %s\n' "${details[i]}"
      fi
    done
  done
  return "$result"
}

audit_table_row() {
  printf '%-*s  ' "$1" "$2"
  shift 2
  while (( $# > 1 )); do
    audit_print_status "$1" 7
    printf '  '
    shift
  done
  audit_print_status "$1" 0
  printf '\n'
}

audit_batch() {
  local scratch=$1 rules=$2 now=$3 domains=$4 cache=$5 name workspace floor width=6
  local status failed=0 unknown=0
  local -a labels=(RDAP CNAME NS MX CERT) statuses
  while IFS= read -r name; do
    if (( ${#name} > width )); then width=${#name}; fi
  done <<< "$domains"
  audit_table_row "$width" Domain "${labels[@]}"
  while IFS= read -r name; do
    if [[ -z $name ]]; then continue; fi
    floor=''
    if [[ -n $rules ]]; then
      floor=$(domain_registrable "$name" "$rules") || floor=''
    fi
    workspace=$(mktemp -d "$scratch/domain.XXXXXXXX") || return 2
    audit_collect "$workspace" "$name" "$floor" "$cache" "$now" "${labels[@]}" > "$workspace/summary"
    statuses=()
    while IFS=$'\t' read -r status _; do
      statuses+=("$status")
      case $status in
        WARN|FAIL) failed=1 ;;
        UNKNOWN) unknown=1 ;;
      esac
    done < "$workspace/summary"
    audit_table_row "$width" "$name" "${statuses[@]}"
  done <<< "$domains"
  if (( failed )); then return 1; fi
  if (( unknown )); then return 3; fi
}
