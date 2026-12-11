#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Asserts that crypto-inventory.json still describes this code.
#
# The inventory is written by hand, because the things worth knowing about a
# primitive - which parameters, in which component, load-bearing for the trust
# anchor or not - are decisions rather than facts a scanner can read off. The
# cost of writing it by hand is that it can quietly stop being true, and a
# cryptographic inventory nobody can trust is worse than none: it gets consulted
# in exactly the situation where being wrong is expensive.
#
# So this holds it to the code in three directions. Every parameter the
# inventory states appears, as a string, where it says it does - move the
# Argon2id cost in one place and this fails. Every cryptographic package the Go
# code imports is declared by some entry. Every algorithm name the browser
# client uses is declared too, which is the only way to notice a primitive that
# arrives as a string rather than an import.
#
# It also renders the document twice and compares. The release builds twice and
# fails if SHA256SUMS differs, and this document is checksummed with the
# binaries, so a non-deterministic render would turn into a failed release
# rather than a failed check. See #395.
set -euo pipefail

cd "$(dirname "$0")/.."

go run ./tools/cbom -verify

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for run in 1 2; do
  SOURCE_DATE_EPOCH=0 go run ./tools/cbom \
    -version "check" -commit "0000000" -out "$tmp/$run.json" >/dev/null
done

if ! cmp -s "$tmp/1.json" "$tmp/2.json"; then
  echo "cbom: two renders of one inventory differ, so a release would fail its"
  echo "      reproducibility check rather than this one:"
  diff -u "$tmp/1.json" "$tmp/2.json" | head -20 | sed 's/^/  /'
  exit 1
fi

echo "cbom: the document renders identically twice."
