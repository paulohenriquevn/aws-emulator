#!/usr/bin/env bash
# Tests that a release publishes the exact binaries the acceptance run tested (#64):
#  - same-artifact.sh refuses a file whose sha256 differs from any sha256 it is given;
#  - the release workflow builds the emulator once, on the tag, with the version stamped in;
#    every acceptance job that runs it records the sha256 it ran; the release job compiles
#    nothing, takes the binaries from this run only and checks them against those records;
#  - the Rust toolchain is the exact release rust-toolchain.toml pins, in every workflow.
# Needs yq (mikefarah, v4), which GitHub's hosted runners have.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
expect() { # name command... : the command succeeds
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi
}
refuses() { # name command... : the command fails
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then fail "$name: it succeeded"; else ok "$name"; fi
}

# same-artifact.sh
printf 'tested\n' >"$work/binary"
sum=$(sha256sum "$work/binary" | cut -d' ' -f1)
other=$(printf 'rebuilt\n' | sha256sum | cut -d' ' -f1)
expect "a file matching every recorded sha256 passes" "$here/same-artifact.sh" "$work/binary" "$sum" "$sum" "$sum"
if [ "$("$here/same-artifact.sh" "$work/binary")" = "$sum" ]; then ok "same-artifact.sh prints the file's sha256"; else fail "same-artifact.sh prints the file's sha256"; fi
refuses "a file another build produced is refused" "$here/same-artifact.sh" "$work/binary" "$sum" "$other"
refuses "an empty record is refused" "$here/same-artifact.sh" "$work/binary" "$sum" ""
refuses "a missing file is refused" "$here/same-artifact.sh" "$work/none" "$sum"

# The workflows.
wf=$root/.github/workflows/fork-acceptance.yml
job() { yq -r ".jobs[\"$1\"]$2" "$wf"; }
runs_of() { yq -r ".jobs[\"$1\"].steps[].run // \"\"" "$wf"; }

toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$root/rust-toolchain.toml" 2>/dev/null || true)
if [[ $toolchain =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then ok "rust-toolchain.toml pins an exact release ($toolchain)"; else fail "rust-toolchain.toml pins an exact release, got '$toolchain'"; fi
floating=$(grep -rnE 'toolchain install stable|rustup default stable|rust-toolchain@(stable|nightly|beta)|toolchain: *stable' "$root/.github" || true)
if [ -z "$floating" ]; then ok "no workflow installs a floating toolchain"; else fail "a workflow installs a floating toolchain: $floating"; fi

if job release '.steps[].run // ""' | grep -qE '(^|[^-])\bcargo +(build|install|run)|\bgo +build|\brustc\b'; then
  fail "the release job compiles nothing"
else
  ok "the release job compiles nothing"
fi
# shellcheck disable=SC2016 # a literal GitHub expression, not a shell one
foreign=$(yq -r '.jobs.release.steps[] | select(.uses // "" | test("download-artifact")) | .with["run-id"] // "<none>"' "$wf" | grep -vxF '${{ github.run_id }}' || true)
downloads=$(yq -r '[.jobs.release.steps[] | select(.uses // "" | test("download-artifact"))] | length' "$wf")
if [ "$downloads" -ge 2 ] && [ -z "$foreign" ]; then ok "the release job takes its binaries from this run only"; else fail "the release job takes its binaries from this run only (downloads $downloads, other run-ids: ${foreign:-none})"; fi

for need in emulator kubernetes eks-provisioner fixtures acceptance; do
  if job release '.needs[]' | grep -qx "$need"; then ok "the release job needs $need"; else fail "the release job needs $need"; fi
done
release_runs=$(runs_of release)
for record in needs.emulator.outputs.emulator-sha256 needs.kubernetes.outputs.emulator-sha256 needs.eks-provisioner.outputs.emulator-sha256 needs.fixtures.outputs.emulator-sha256 needs.eks-provisioner.outputs.provisioner-sha256; do
  if yq -r '.jobs.release.steps[] | select(.run // "" | test("fork/ci/same-artifact.sh")) | (.env // {}) | to_entries[] | .value' "$wf" | grep -qF "$record"; then
    ok "the release job checks the published file against $record"
  else
    fail "the release job checks the published file against $record"
  fi
done
if grep -q 'fork/ci/check-version.sh' <<<"$release_runs"; then ok "the release job checks the published version"; else fail "the release job checks the published version"; fi
if job release '.if' | grep -q 'tested-tree.outputs.run-id'; then fail "the release job does not publish a reused run's binaries"; else ok "the release job does not publish a reused run's binaries"; fi

for name in emulator kubernetes eks-provisioner fixtures; do
  if [ "$(job "$name" '.outputs["emulator-sha256"] // ""')" != "" ]; then ok "job $name records the sha256 of the emulator it ran"; else fail "job $name records the sha256 of the emulator it ran"; fi
done
for name in kubernetes eks-provisioner fixtures; do
  if runs_of "$name" | grep -q 'fork/ci/same-artifact.sh'; then ok "job $name checks it runs the binary the emulator job built"; else fail "job $name checks it runs the binary the emulator job built"; fi
done
if [ "$(job eks-provisioner '.outputs["provisioner-sha256"] // ""')" != "" ]; then ok "job eks-provisioner records the sha256 of the provisioner it ran"; else fail "job eks-provisioner records the sha256 of the provisioner it ran"; fi

stamp=$(yq -r '.jobs.emulator.steps | to_entries[] | select(.value.run // "" | test("fork/ci/release-version.sh")) | .key' "$wf" | head -1)
build=$(yq -r '.jobs.emulator.steps | to_entries[] | select(.value.run // "" | test("cargo build -p aws-emulator-fork-router")) | .key' "$wf" | head -1)
if [ -n "$stamp" ] && [ -n "$build" ] && [ "$stamp" -lt "$build" ]; then ok "the emulator job stamps the version before it builds"; else fail "the emulator job stamps the version before it builds (stamp step '${stamp}', build step '${build}')"; fi
if runs_of tested-tree | grep -q 'refs/tags/'; then ok "a tag run never reuses an earlier run's binaries"; else fail "a tag run never reuses an earlier run's binaries"; fi

exit "$failures"
