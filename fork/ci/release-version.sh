#!/usr/bin/env bash
# release-version.sh <tag> <commit> [changelog]
#
# Prints, one NAME=value per line for $GITHUB_ENV, what a release build stamps into the
# emulator (fork/router/src/main.rs reads them with option_env!): the version is the tag
# without its v, the release date is the date of that version's section of fork/CHANGELOG.md
# (the day of the build for a -rc.N pre-release, which has no section), and the commit is the
# one the tag names. Without them `--version` prints 0.1.0-dev, unreleased and unknown (#62).
set -euo pipefail

usage="usage: $0 <tag vX.Y.Z or vX.Y.Z-rc.N> <commit> [changelog]"
tag=${1:?$usage}
commit=${2:-}
changelog=${3:-$(cd "$(dirname "$0")/.." && pwd)/CHANGELOG.md}
die() { printf 'release-version: %s\n' "$*" >&2; exit 1; }

[[ -n $commit ]] || die "no commit; $usage"
[[ $tag =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-rc\.[0-9]+)?$ ]] || die "$tag is not a version tag; $usage"
version=${tag#v}

if [[ -n ${BASH_REMATCH[2]} ]]; then
  date=$(date -u +%F)
else
  date=$(awk -v heading="## [$version] - " 'index($0, heading) == 1 {print substr($0, length(heading) + 1); exit}' "$changelog")
  [[ $date =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
    die "$changelog has no section '## [$version] - YYYY-MM-DD' to date the release"
fi

printf 'EMULATOR_VERSION=%s\nEMULATOR_RELEASE_DATE=%s\nEMULATOR_COMMIT=%s\n' "$version" "$date" "$commit"
