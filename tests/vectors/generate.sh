#!/usr/bin/env bash
# Generates SSH test vectors with the reference implementation (OpenSSH ssh-keygen).
# Outputs are committed so tests on every OS run without ssh-keygen (roadmap phase 1).
#
#   tests/vectors/generate.sh [--force]
#
# Every key here is a throwaway TEST key with no passphrase. Never use them anywhere else.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$here/data"

if [[ -e "$out" && "${1:-}" != "--force" ]]; then
  echo "error: $out exists; rerun with --force to regenerate (changes every key and signature)" >&2
  exit 1
fi

command -v ssh-keygen >/dev/null || { echo "error: ssh-keygen not found" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/keys" "$out/messages" "$out/sigs"

# --- keys -----------------------------------------------------------------
# name|ssh-keygen args
keys=(
  "ed25519|-t ed25519"
  "ecdsa-p256|-t ecdsa -b 256"
  "ecdsa-p384|-t ecdsa -b 384"
  "ecdsa-p521|-t ecdsa -b 521"
  "rsa-2048|-t rsa -b 2048"
  "rsa-3072|-t rsa -b 3072"
)

for entry in "${keys[@]}"; do
  name="${entry%%|*}"
  args="${entry#*|}"
  # shellcheck disable=SC2086
  ssh-keygen -q $args -N "" -C "test-$name@sshpoc" -f "$out/keys/$name"
done

# --- messages -------------------------------------------------------------
# Byte-exact inputs. printf keeps \r, \n and \0 exactly as written.
printf ''                                   > "$out/messages/empty"
printf 'hello'                              > "$out/messages/hello"
printf 'line1\r\nline2\nno-trailing-newline' > "$out/messages/crlf-mixed"
printf 'nul\0inside\0bytes'                 > "$out/messages/binary"
printf 'sshpoc-request-v1\nGET\nlocalhost:5001\n/whoami?x=1\n1764280000\nAAAAAAAAAAAAAAAAAAAAAA\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n6XUITadC8biZ6TH3m8ndRk7P7+4/5fPMa6IufetLdL0' \
                                            > "$out/messages/canonical-request"
head -c 65536 /dev/urandom                  > "$out/messages/random-64k"

# --- signatures -----------------------------------------------------------
namespaces=(sshpoc-request-v1 sshpoc-enroll-v1 sshpoc-host-v1)
hashalgs=(sha512 sha256)

manifest="$out/manifest.json"
{
  echo "{"
  echo "  \"generator\": \"$(ssh -V 2>&1 | tr -d '"')\","
  echo "  \"keys\": ["
  first=1
  for entry in "${keys[@]}"; do
    name="${entry%%|*}"
    fp="$(ssh-keygen -l -E sha256 -f "$out/keys/$name.pub" | awk '{print $2}')"
    [[ $first -eq 1 ]] || echo ","
    first=0
    printf '    { "name": "%s", "private": "keys/%s", "public": "keys/%s.pub", "fingerprint": "%s" }' "$name" "$name" "$name" "$fp"
  done
  echo
  echo "  ],"
  echo "  \"signatures\": ["
  first=1
  for entry in "${keys[@]}"; do
    key="${entry%%|*}"
    for msg in "$out"/messages/*; do
      msgname="$(basename "$msg")"
      for ns in "${namespaces[@]}"; do
        for h in "${hashalgs[@]}"; do
          sig="sigs/$key.$msgname.$ns.$h.sig"
          # ssh-keygen writes <file>.sig next to the input; sign a copy so outputs land in sigs/.
          tmp="$(mktemp -d)"
          cp "$msg" "$tmp/msg"
          ssh-keygen -q -Y sign -f "$out/keys/$key" -n "$ns" -O hashalg="$h" "$tmp/msg"
          mv "$tmp/msg.sig" "$out/$sig"
          rm -rf "$tmp"
          [[ $first -eq 1 ]] || echo ","
          first=0
          printf '    { "key": "%s", "message": "messages/%s", "namespace": "%s", "hashAlgorithm": "%s", "signature": "%s" }' "$key" "$msgname" "$ns" "$h" "$sig"
        done
      done
    done
  done
  echo
  echo "  ]"
  echo "}"
} > "$manifest"

# --- self-check: every vector verifies with ssh-keygen --------------------
allowed="$(mktemp)"
for entry in "${keys[@]}"; do
  name="${entry%%|*}"
  echo "test-$name@sshpoc namespaces=\"$(IFS=,; echo "${namespaces[*]}")\" $(cut -d' ' -f1,2 "$out/keys/$name.pub")" >> "$allowed"
done

count=0
while read -r key msg ns sig; do
  ssh-keygen -q -Y verify -f "$allowed" -I "test-$key@sshpoc" -n "$ns" -s "$out/$sig" < "$out/$msg" >/dev/null
  count=$((count + 1))
done < <(python3 -c '
import json, sys
for s in json.load(open(sys.argv[1]))["signatures"]:
    print(s["key"], s["message"], s["namespace"], s["signature"])
' "$manifest")
rm -f "$allowed"

echo "generated ${#keys[@]} keys and $count signatures in $out (all verified with ssh-keygen)"
