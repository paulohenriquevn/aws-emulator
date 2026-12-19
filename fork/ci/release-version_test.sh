#!/usr/bin/env bash
# Tests for release-version.sh, which derives the variables a release build stamps into the
# emulator (EMULATOR_VERSION, EMULATOR_RELEASE_DATE, EMULATOR_COMMIT) from the tag, and for
# check-version.sh, which refuses to publish a binary whose --version is not the tag's (#62).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/CHANGELOG.md" <<'MD'
# Changelog

## [Unreleased]

## [1.2.3] - 2026-12-19

### Fixed
- something

## [1.2.2] - 2026-12-01
MD

failures=0
check() { # name expected got
  if [ "$3" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: want '$2', got '$3'"; failures=$((failures + 1)); fi
}
refuses() { # name command...
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then echo "FAIL $name: it succeeded"; failures=$((failures + 1)); else echo "ok   $name"; fi
}

check "a release tag gives its version, its changelog date and the commit" \
  "EMULATOR_VERSION=1.2.3
EMULATOR_RELEASE_DATE=2026-12-19
EMULATOR_COMMIT=0123abcd" \
  "$("$here/release-version.sh" v1.2.3 0123abcd "$work/CHANGELOG.md")"

rc=$("$here/release-version.sh" v1.2.4-rc.1 0123abcd "$work/CHANGELOG.md")
check "a pre-release tag keeps its -rc suffix" "EMULATOR_VERSION=1.2.4-rc.1" "$(sed -n 1p <<<"$rc")"
if [[ $(sed -n 2p <<<"$rc") =~ ^EMULATOR_RELEASE_DATE=[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "ok   a pre-release is dated the day it is built"
else
  echo "FAIL a pre-release is dated the day it is built: got '$(sed -n 2p <<<"$rc")'"; failures=$((failures + 1))
fi

refuses "a release with no changelog section is refused" "$here/release-version.sh" v9.9.9 0123abcd "$work/CHANGELOG.md"
refuses "a tag that is not a version is refused" "$here/release-version.sh" main 0123abcd "$work/CHANGELOG.md"
refuses "a tag without its v is refused" "$here/release-version.sh" 1.2.3 0123abcd "$work/CHANGELOG.md"
refuses "an empty commit is refused" "$here/release-version.sh" v1.2.3 "" "$work/CHANGELOG.md"

fake() { # file version-output
  # shellcheck disable=SC2016 # $1 belongs to the fake binary, not to this function
  printf '#!/usr/bin/env bash\n[ "$1" = --version ] || exit 2\nprintf %%s %q\n' "$2" >"$1"
  chmod +x "$1"
}
fake "$work/stamped" $'Version: 1.2.3\nRelease date: 2026-12-19\nCommit: 0123abcd'
fake "$work/unstamped" $'Version: 0.1.0-dev\nRelease date: unreleased\nCommit: unknown'
fake "$work/other" $'Version: 1.2.4\nRelease date: 2026-12-19\nCommit: 0123abcd'
fake "$work/undated" $'Version: 1.2.3\nRelease date: unreleased\nCommit: unknown'

if "$here/check-version.sh" "$work/stamped" v1.2.3 >/dev/null; then
  echo "ok   a binary stamped with the tag passes"
else
  echo "FAIL a binary stamped with the tag passes"; failures=$((failures + 1))
fi
refuses "an unstamped binary is refused" "$here/check-version.sh" "$work/unstamped" v1.2.3
refuses "a binary of another version is refused" "$here/check-version.sh" "$work/other" v1.2.3
refuses "a binary with no date or commit is refused" "$here/check-version.sh" "$work/undated" v1.2.3
refuses "a missing binary is refused" "$here/check-version.sh" "$work/none" v1.2.3

exit "$failures"
