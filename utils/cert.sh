cert_fetch() {
  local workspace=$1 name=$2 now=$3
  LC_ALL=C timeout -k 1 10 openssl s_client -connect "$name:443" -servername "$name" \
    -verify_hostname "$name" -verify_return_error -purpose sslserver -attime "$now" \
    -nameopt RFC2253 -no_ign_eof </dev/null > "$workspace/session" 2> "$workspace/error"
}

cert_metadata() {
  local LC_ALL=C
  export LC_ALL
  openssl x509 -in "$1/session" -noout -dates -issuer -nameopt RFC2253 -ext subjectAltName \
    -text -certopt no_header,no_version,no_serial,no_validity,no_subject,no_issuer,no_extensions,no_sigdump,no_aux \
    2> "$1/parse-error" | awk -v name="$2" '
    BEGIN {
      wildcard = name
      sub(/^[^.]+[.]/, "*.", wildcard)
      hostname = "-"
    }
    /^notBefore=/ { start = substr($0, 11) }
    /^notAfter=/ { end = substr($0, 10) }
    /^issuer=/ { issuer = substr($0, 8) }
    /^X509v3 Subject Alternative Name:/ {
      # OpenSSL also accepts common names and partial wildcards.
      if (getline <= 0) exit 1
      sub(/^ +/, "")
      count = split($0, names, ", ")
      for (i = 1; i <= count; i++) {
        if (names[i] !~ /^DNS:/) continue
        dns = tolower(substr(names[i], 5))
        if (dns == name || dns == wildcard) hostname = dns
      }
    }
    /Signature Algorithm:/ { signature = $3 }
    /Public Key Algorithm:/ { key = $4 }
    /Public-Key:/ { bits = $2; sub(/^[(]/, "", bits) }
    /NIST CURVE:/ { curve = $3 }
    END {
      if (!start || !end || !issuer) exit 1
      if (key == "id-ecPublicKey" && curve) key = "EC " curve
      else if (key == "rsaEncryption" && bits) key = "RSA " bits
      print start "\t" end "\t" issuer "\t" hostname "\t" key "\t" signature
    }'
}

cert_check() {
  local workspace=$1 name=$2 now=$3 code reason metadata start end issuer hostname key signature
  local before after expires remaining days unit=days status=PASS
  local -a details
  code=0
  cert_fetch "$workspace" "$name" "$now" || code=$?
  if (( code != 0 )); then
    reason=$(awk 'sub(/^verify error:num=[0-9]*:/, "") { print; exit }' "$workspace/error")
    if [[ -n $reason ]]; then
      audit_emit FAIL "$name" "$reason"
    elif [[ $code == 124 || $code == 137 ]]; then
      audit_emit UNKNOWN "$name" 'TLS connection timed out'
    else
      audit_emit UNKNOWN "$name" 'TLS connection failed'
    fi
    return
  fi
  if ! metadata=$(cert_metadata "$workspace" "$name"); then
    audit_emit UNKNOWN "$name" 'certificate metadata unavailable'
    return
  fi
  IFS=$'\t' read -r start end issuer hostname key signature <<< "$metadata"
  if [[ $hostname == - ]]; then
    audit_emit FAIL "$name" 'no matching DNS subject alternative name'
    return
  fi
  if ! before=$(LC_ALL=C date -ud "$start" +%s) || ! after=$(LC_ALL=C date -ud "$end" +%s) ||
    ! expires=$(date -ud "@$after" +%FT%TZ); then
    audit_emit UNKNOWN "$name" 'invalid certificate dates'
    return
  fi
  remaining=$((after - now))
  if (( remaining <= 30 * 86400 && remaining * 3 <= after - before )); then
    status=WARN
    days=$(((remaining + 86399) / 86400))
    if (( days == 1 )); then unit=day; fi
    reason="expires in $days $unit ($expires)"
  else
    reason="expires $expires"
  fi
  details=("issuer: $issuer" "hostname: $hostname")
  if [[ -n $key ]]; then details+=("pubkey: $key"); fi
  if [[ -n $signature ]]; then details+=("signature: $signature"); fi
  audit_emit "$status" "$name" "$reason" "${details[@]}"
}
