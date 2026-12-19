#!/usr/bin/env bash
# check-version.sh <emulator binary> <tag>
#
# Fails unless `<binary> --version` prints the tag's version with a release date and a
# commit, so a release never publishes a binary that cannot say which release it is (#62).
set -euo pipefail

usage="usage: $0 <emulator binary> <tag>"
binary=${1:?$usage}
tag=${2:?$usage}
die() { printf 'check-version: %s\n' "$*" >&2; exit 1; }

[[ -x $binary ]] || die "$binary is not an executable"
printed=$("$binary" --version) || die "$binary --version failed"
printf '%s\n' "$printed"
version=$(sed -n 's/^Version: //p' <<<"$printed")
date=$(sed -n 's/^Release date: //p' <<<"$printed")
commit=$(sed -n 's/^Commit: //p' <<<"$printed")
[[ $version == "${tag#v}" ]] || die "$binary is version '$version', the tag is $tag"
[[ $date =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "$binary has no release date: '$date'"
[[ -n $commit && $commit != unknown ]] || die "$binary has no commit: '$commit'"
