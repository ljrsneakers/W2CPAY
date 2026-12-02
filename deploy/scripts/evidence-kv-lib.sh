#!/usr/bin/env bash
# Strict parser for signed, line-oriented evidence.  Callers must freeze the
# source before signature verification and pass that same frozen pathname.

w2cpay_evidence_require_schema() {
  local file="$1" expected_keys="$2" max_bytes="$3" actual_keys
  [[ -f "$file" && ! -L "$file" ]] || return 1
  [[ "$(wc -c <"$file")" -le "$max_bytes" ]] || return 1
  # Canonical evidence is printable ASCII key=value, LF terminated.  This also
  # rejects CRLF, embedded control characters, comments and blank lines.
  LC_ALL=C grep -q '[^ -~]' "$file" && return 1
  [[ -s "$file" && "$(tail -c 1 "$file" | od -An -tuC | tr -d ' ')" == 10 ]] || return 1
  LC_ALL=C awk '
    !/^[a-z][a-z0-9_]*=[ -~]*$/ { exit 1 }
    { key=$0; sub(/=.*/, "", key); if (seen[key]++) exit 1; print key }
  ' "$file" >"$file.keys" || { rm -f -- "$file.keys"; return 1; }
  actual_keys="$(cat "$file.keys")"; rm -f -- "$file.keys"
  [[ "$actual_keys" == "$expected_keys" ]]
}

w2cpay_evidence_value() {
  local file="$1" key="$2"
  LC_ALL=C awk -v k="$key" 'index($0,k "=")==1 { print substr($0,length(k)+2); found++ } END { if(found!=1) exit 1 }' "$file"
}
