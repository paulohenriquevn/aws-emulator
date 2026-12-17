#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
#
# The snapshot part of e2e-volumes.sh, which sources it while the pod writer mounts the claim
# data in the namespace ebs, with $MARKER in /data/marker.
SNAPSHOTS=$WORK/provisioner/snapshots/$REGION
kubectl apply -f - >>"$LOG" <<CLASS
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshotClass
metadata: {name: e2e}
driver: ebs.csi.aws.com
deletionPolicy: Delete
CLASS
# The EBS id behind a VolumeSnapshot, once the driver has made the snapshot.
snapshot_id() {
  kubectl get volumesnapshotcontents -o json | jq -er --arg name "$1" \
    '.items[] | select(.spec.volumeSnapshotRef.name == $name) | .status.snapshotHandle // empty'
}
snapshot_has_file() { "${AS_ROOT[@]}" test -s "$SNAPSHOTS/$(snapshot_id "$1").img"; }
snapshot_is_ready() { [[ $(kubectl -n ebs get volumesnapshot "$1" -o jsonpath='{.status.readyToUse}') == true ]]; }
take_snapshot() {
  kubectl apply -f - >>"$LOG" <<SNAPSHOT
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: $1, namespace: ebs}
spec:
  volumeSnapshotClassName: e2e
  source: {persistentVolumeClaimName: data}
SNAPSHOT
}
snapshot_failed() {
  kubectl -n ebs describe volumesnapshots
  kubectl describe volumesnapshotcontents
  kubectl -n kube-system logs -l app=ebs-csi-controller -c csi-snapshotter --tail 40 || true
  tail -n 20 "$WORK/provisioner.log"
  fail "$1"
}

take_snapshot first
wait_for 60 snapshot_is_ready first || snapshot_failed "the snapshot did not become ready"
wait_for 30 snapshot_has_file first || snapshot_failed "the provisioner did not copy the volume"
in_pod sh -c 'echo overwritten >/data/marker && sync'
kubectl apply -f - >>"$LOG" <<CLAIM
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: restored, namespace: ebs}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: e2e-gp3
  dataSource: {apiGroup: snapshot.storage.k8s.io, kind: VolumeSnapshot, name: first}
  resources: {requests: {storage: 2Gi}}
CLAIM
volume_pod reader restored
got=$(kubectl -n ebs exec reader -- cat /data/marker)
[[ $got == "$MARKER" ]] || fail "the restored volume holds [$got], not the marker of the snapshot"
[[ $(in_pod cat /data/marker) == overwritten ]] || fail "the restore changed the source volume"
size=$(kubectl -n ebs exec reader -- df -Pk /data | awk 'NR == 2 { print $2 }')
((size > 1500000)) || fail "the restored file system has $size KiB, less than the 2 GiB asked for"
say "a claim restored from a VolumeSnapshot holds the data of the snapshot, in a larger volume"

# The writers of the volume are held while it is copied. A provisioner killed in the middle
# must let them go. A cp that waits first makes the middle long enough to act in.
mkdir -p "$WORK/slow"
printf '#!/bin/sh\ntouch "%s"\nsleep 45\nexec %s "$@"\n' "$WORK/slow/copying" "$(command -v cp)" >"$WORK/slow/cp"
chmod +x "$WORK/slow/cp"
stop_provisioner -TERM
fast_path=$PATH
PATH=$WORK/slow:$PATH
start_provisioner
PATH=$fast_path
wait_for 60 kubectl get namespace ebs || fail "the restarted provisioner does not authenticate kubectl"
take_snapshot second
wait_for 60 test -e "$WORK/slow/copying" || snapshot_failed "the second copy did not start"
# timeout runs on this side: a write to a frozen file system cannot be killed.
write_as_admin() { timeout 10 docker exec "eks-$REGION-$CLUSTER-control-plane" kubectl --kubeconfig /etc/kubernetes/admin.conf -n ebs exec writer -- sh -c "echo $1 >/data/$1 && sync -f /data/$1"; }
if write_as_admin held >>"$LOG" 2>&1; then
  fail "the volume took a write while it was copied"
fi
stop_provisioner -KILL
wait_for 10 write_as_admin released || fail "the file system stayed frozen after the provisioner was killed"
"${AS_ROOT[@]}" pkill -f "^/bin/sh $WORK/slow/cp" || true
start_provisioner
wait_for 60 snapshot_has_file second || snapshot_failed "the restarted provisioner did not copy the volume"
partial_is_gone() { [[ -z $("${AS_ROOT[@]}" find "$SNAPSHOTS" -name '*.partial') ]]; }
wait_for 15 partial_is_gone || fail "the copy cut short was kept"
say "a volume takes no write while it is copied, and a killed provisioner lets its writers go"

wait_for 60 kubectl get namespace ebs || fail "the restarted provisioner does not authenticate kubectl"
kubectl -n ebs delete volumesnapshot first second --wait --timeout=120s >>"$LOG"
no_snapshot_file() { [[ -z $("${AS_ROOT[@]}" find "$SNAPSHOTS" -name '*.img') ]]; }
wait_for 60 no_snapshot_file || fail "the data of a deleted snapshot was kept"
say "deleting a snapshot deletes its data"
