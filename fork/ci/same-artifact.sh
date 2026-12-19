#!/usr/bin/env bash
# same-artifact.sh <file> [sha256 ...]
#
# Prints the sha256 of <file>, and fails when any sha256 given differs from it or is empty.
# The acceptance jobs check with it that they run the binary the emulator job built, and the
# release job that the file it publishes is that binary and the one every job ran (#64).
set -euo pipefail

usage="usage: $0 <file> [sha256 ...]"
file=${1:?$usage}
shift
die() { printf 'same-artifact: %s\n' "$*" >&2; exit 1; }

[[ -f $file ]] || die "$file does not exist"
sum=$(sha256sum "$file" | cut -d' ' -f1)
for want in "$@"; do
  [[ -n $want ]] || die "an empty sha256 was given for $file: a job did not record what it ran"
  [[ $want == "$sum" ]] || die "$file is $sum, but a job recorded $want: not the same build"
done
printf '%s\n' "$sum"
