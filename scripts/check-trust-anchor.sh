#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Lists every cryptographic package linked into the command line client, and
# fails when that list changes without the change being recorded.
#
# The client is this project's trust anchor: it is the program somebody fetches
# in order to check everything else, so what it links is part of what they are
# asked to trust (internal/signature/minisign.go). crypto-inventory.json
# declares the primitives this project *uses*; this is the wider question of
# what is *present*, which a dependency can change without anybody writing a
# line of cryptographic code.
#
# The expected list is checked in, so a bump that pulls in a new primitive
# arrives as a diff in review rather than as a surprise in a binary. That is the
# whole mechanism: there is no judgement here about which packages are
# acceptable, only the requirement that a change to the set is seen by a human.
#
# Two things the list makes visible that are easy to miss. crypto/tls reaches
# most of it - ECDSA, RSA, DSA, MD5, RC4, SHA-1, DES - none of which this
# project calls, and all of which are in the binary. And Go's own crypto/mlkem,
# crypto/mldsa and crypto/hpke are in there too, which is why the client already
# negotiates a hybrid key exchange without this project configuring one. See
# #400 and #399.
set -euo pipefail

cd "$(dirname "$0")/.."

expected="trust-anchor-crypto.txt"

# A package counts when its import path names a cryptographic namespace, or
# when it comes from a module this project treats as cryptographic. Everything
# else - hash/crc32, internal/chacha8rand, os/signal - is noise here.
crypto_modules="github.com/cloudflare/circl"

observed=$(
  go list -deps -f '{{.ImportPath}}	{{if .Module}}{{.Module.Path}}{{else}}std{{end}}' \
    ./cmd/sendan-cli |
    awk -F'\t' -v mods="$crypto_modules" '
      BEGIN { split(mods, m, " ") }
      {
        keep = ($1 ~ /crypto/)
        for (i in m) if ($2 == m[i]) keep = 1
        if (keep) printf "%s\t%s\n", $1, $2
      }' |
    LC_ALL=C sort
)

if [ "${1:-}" = "--update" ]; then
  {
    echo "# Cryptographic packages linked into cmd/sendan-cli, the trust anchor."
    echo "# Regenerate with scripts/check-trust-anchor.sh --update; a change here"
    echo "# is a change to what the client contains, and wants reading."
    printf '%s\n' "$observed"
  } > "$expected"
  echo "trust anchor: $(printf '%s\n' "$observed" | grep -c .) packages recorded in $expected"
  exit 0
fi

if [ ! -f "$expected" ]; then
  echo "$expected does not exist; run scripts/check-trust-anchor.sh --update"
  exit 1
fi

if ! diff -u <(grep -v '^#' "$expected") <(printf '%s\n' "$observed") > /tmp/trust-anchor.diff; then
  echo "The cryptographic packages in the command line client have changed:"
  echo
  sed 's/^/  /' /tmp/trust-anchor.diff
  echo
  echo "A line added here is a primitive that is now in the trust anchor. Read it,"
  echo "then record it with scripts/check-trust-anchor.sh --update."
  rm -f /tmp/trust-anchor.diff
  exit 1
fi
rm -f /tmp/trust-anchor.diff

echo "trust anchor: $(printf '%s\n' "$observed" | grep -c .) cryptographic packages, as recorded."
