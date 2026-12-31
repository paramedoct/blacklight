domain_normalize() {
  local name
  name=$1
  case $name in
    ''|*[[:space:]/:@\\\*\[\]\?#%]*|.*|*..*) return 1 ;;
  esac
  name=$(idn2 --quiet -- "$name" 2>/dev/null) || return 1
  name=$(printf '%s' "${name%.}" | LC_ALL=C tr '[:upper:]' '[:lower:]')
  printf '%s\n' "$name" | LC_ALL=C awk -F. '
    NF < 2 || length($0) > 253 || $NF ~ /^[0-9]+$/ { exit 1 }
    {
      for (i = 1; i <= NF; i++)
        if (length($i) > 63 || $i !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) exit 1
      print
    }'
}

domain_registrable() {
  LC_ALL=C awk -v name="$1" '
    /^[a-z0-9!*]/ { rules[$0] = 1 }
    END {
      count = split(name, labels, ".")
      longest = 1
      for (i = count; i >= 1; i--) {
        suffix = i == count ? labels[i] : labels[i] "." suffix
        level = count - i + 1
        if (rules["!" suffix]) {
          longest = level - 1
          break
        }
        if (rules[suffix] && level > longest) longest = level
        if (i > 1 && rules["*." suffix] && level + 1 > longest) longest = level + 1
      }
      if (count <= longest) exit 1
      first = count - longest
      domain = labels[first]
      for (i = first + 1; i <= count; i++) domain = domain "." labels[i]
      print domain
    }' "$2"
}

domain_config_root() {
  if [[ -n ${BLACKLIGHT_HOME:-} ]]; then
    printf '%s\n' "$BLACKLIGHT_HOME"
  elif [[ -n ${XDG_CONFIG_HOME:-} ]]; then
    printf '%s\n' "$XDG_CONFIG_HOME/blacklight"
  elif [[ -n ${HOME:-} ]]; then
    printf '%s\n' "$HOME/.config/blacklight"
  else
    return 1
  fi
}

domain_read_list() {
  local root=$1 file=$1/domains
  if [[ -f $file ]]; then
    LC_ALL=C sort -u -- "$file" || return 2
    return
  fi
  if [[ ! -e $file && ! -L $file ]]; then
    while [[ ! -e $root && ! -L $root && $root != . && $root != / ]]; do
      case $root in
        */*) root=${root%/*}; root=${root:-/} ;;
        *) root=. ;;
      esac
    done
    if [[ -d $root && -x $root ]]; then return 0; fi
  fi
  printf 'Cannot read audit list: %s\n' "$file" >&2
  return 2
}

domain_list() {
  local root
  if ! root=$(domain_config_root); then
    printf 'Blacklight configuration directory is unavailable.\n' >&2
    return 2
  fi
  domain_read_list "$root"
}
