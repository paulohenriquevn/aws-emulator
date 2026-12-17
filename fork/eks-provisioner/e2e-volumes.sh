#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
#
# The EBS part of e2e.sh, which sources it once the cluster and its node group run.
#
# An attached volume is a loop device of the host's kernel, which every cluster on the host
# shares, so each step ends by counting the ones this provisioner holds.
EBS_CSI_CHART_VERSION=2.70.0
# The release of the csi-snapshotter that chart runs.
SNAPSHOTTER_VERSION=8.7.1
VOLUMES=$WORK/provisioner/volumes
all_loops() { "${AS_ROOT[@]}" losetup --list --noheadings --raw --output NAME,BACK-FILE | sort; }
our_loops() { all_loops | grep -F "$VOLUMES/" || true; }
loops_are() { [[ $(our_loops | grep -c .) == "$1" ]]; }
volume_attachments_are() { local list; list=$(kubectl get volumeattachments -o name) && [[ $(grep -c . <<<"$list") == "$1" ]]; }
LOOPS_BEFORE=$(all_loops)
loops_are 0 || fail "loop devices before any volume: $(our_loops)"

# The driver as published, with its IRSA role. Its node plugin reads the node's instance from
# the Node object, because a node container has no instance metadata service. It is kept off
# kind's control plane node, which is no instance and which an EKS cluster does not list.
CSI_ROLE=$(aws iam create-role --role-name "$CLUSTER-ebs-csi" --query Role.Arn --output text --assume-role-policy-document "$(
  jq -cn --arg provider "$PROVIDER" --arg federated "arn:aws:iam::$ACCOUNT:oidc-provider/$PROVIDER" \
    '{Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Federated:$federated},Action:"sts:AssumeRoleWithWebIdentity",
      Condition:{StringEquals:{($provider+":sub"):"system:serviceaccount:kube-system:ebs-csi-controller-sa",($provider+":aud"):"sts.amazonaws.com"}}}]}')")
# The emulator enforces the role: without these the driver's health check answers 403.
CSI_ACTIONS='["ec2:DescribeAvailabilityZones","ec2:DescribeInstances","ec2:DescribeInstanceTypes","ec2:DescribeVolumes",
  "ec2:DescribeVolumeStatus","ec2:DescribeVolumesModifications","ec2:DescribeSnapshots","ec2:DescribeTags","ec2:CreateTags",
  "ec2:CreateVolume","ec2:DeleteVolume","ec2:AttachVolume","ec2:DetachVolume","ec2:ModifyVolume",
  "ec2:CreateSnapshot","ec2:DeleteSnapshot"]'
aws iam put-role-policy --role-name "$CLUSTER-ebs-csi" --policy-name ebs-csi --policy-document \
  "$(jq -cn --argjson actions "$CSI_ACTIONS" '{Version:"2012-10-17",Statement:[{Effect:"Allow",Action:$actions,Resource:"*"}]}')"
# The driver's chart adds its snapshotter only to a cluster that has the snapshot CRDs.
SNAPSHOTTER=https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v$SNAPSHOTTER_VERSION
for crd in volumesnapshotclasses volumesnapshotcontents volumesnapshots; do
  kubectl apply -f "$SNAPSHOTTER/client/config/crd/snapshot.storage.k8s.io_$crd.yaml" >>"$LOG"
done
for manifest in rbac-snapshot-controller setup-snapshot-controller; do
  kubectl apply -f "$SNAPSHOTTER/deploy/kubernetes/snapshot-controller/$manifest.yaml" >>"$LOG"
done
# The chart's own images come from ECR Public, which throttles the shared addresses of
# GitHub's runners (TOOMANYREQUESTS on its manifests, run 49964977139). The same releases are
# published on registry.k8s.io, which does not: the driver under the digest ECR Public serves,
# the sidecars as the upstream builds of the versions chart 2.70.0 runs (ECR Public's
# -eksbuild.1 tags rebuild them). Each is pinned by the digest of its index, resolved on
# 2026-12-17, loaded into the nodes, and named in the chart's values, one
# "<values key>=<image>@<digest>" per line.
EBS_CSI_IMAGES="image=registry.k8s.io/provider-aws/aws-ebs-csi-driver:v1.70.0@sha256:fb946821ebe26fdcd7fb9a6adc4e38b2c636957c42bdd2cb06723e77f834fce9
sidecars.attacher.image=registry.k8s.io/sig-storage/csi-attacher:v4.13.1@sha256:b398d0f5a30202b5261412023b24057bc5a493d8b2b5dad25ebf5c89966e1559
sidecars.nodeDriverRegistrar.image=registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.18.1@sha256:f847fb218cdf1d0f0fa79772ca6f46e11d25635eb49c06efb5dccd00b5245ef5
sidecars.provisioner.image=registry.k8s.io/sig-storage/csi-provisioner:v6.4.1@sha256:9e76a2c599ffd7a66f08feeb62ddec61e3545eaa442f8f8f6a495569c0b06829
sidecars.resizer.image=registry.k8s.io/sig-storage/csi-resizer:v2.3.1@sha256:d5b040c2f6ffb25127169feeb845aaf1fa3279e510d71fbebe386b5becc625cc
sidecars.snapshotter.image=registry.k8s.io/sig-storage/csi-snapshotter:v8.7.1@sha256:b534b99edb61a5f95e297da8e2a133d36e27ad098e2f643393986e86f093d425
sidecars.livenessProbe.image=registry.k8s.io/sig-storage/livenessprobe:v2.20.1@sha256:d06ac4f9242654f278d9c8a4e343b0516542bfc614218d469959c6428765e97f"
[[ $EBS_CSI_IMAGES == *"/aws-ebs-csi-driver:v1.${EBS_CSI_CHART_VERSION#2.}@"* ]] ||
  fail "EBS_CSI_IMAGES does not name the driver release of the chart $EBS_CSI_CHART_VERSION"
EBS_CSI_IMAGE_VALUES=()
for entry in $EBS_CSI_IMAGES; do
  key=${entry%%=*}
  pin=${entry#*=}
  image=${pin%@*}
  preload_image "$image" "$pin"
  EBS_CSI_IMAGE_VALUES+=(--set "$key.repository=${image%:*}" --set "$key.tag=${image##*:}")
done
say "the EBS CSI driver images are loaded into the nodes"
helm upgrade --install aws-ebs-csi-driver aws-ebs-csi-driver --version "$EBS_CSI_CHART_VERSION" \
  --repo https://kubernetes-sigs.github.io/aws-ebs-csi-driver --namespace kube-system \
  "${EBS_CSI_IMAGE_VALUES[@]}" --set controller.replicaCount=1 --set controller.region="$REGION" --set node.metadataSources=kubernetes \
  --set-json 'node.affinity={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"node-role.kubernetes.io/control-plane","operator":"DoesNotExist"}]}]}}}' \
  --set-string "controller.serviceAccount.annotations.eks\.amazonaws\.com/role-arn=$CSI_ROLE" \
  --wait --timeout 6m >>"$LOG" 2>&1 || {
  tail -n 5 "$LOG"
  kubectl -n kube-system get pods -o wide
  kubectl -n kube-system describe pods -l app.kubernetes.io/name=aws-ebs-csi-driver | tail -n 60
  kubectl -n kube-system logs -l app.kubernetes.io/name=aws-ebs-csi-driver -c ebs-plugin --tail 40 || true
  kubectl -n kube-system get events --sort-by=.lastTimestamp | tail -n 30
  fail "the EBS CSI driver did not become ready"
}
say "the EBS CSI driver chart $EBS_CSI_CHART_VERSION runs"

kubectl create namespace ebs >>"$LOG"
kubectl apply -f - >>"$LOG" <<VOLUME
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: e2e-gp3}
provisioner: ebs.csi.aws.com
parameters: {type: gp3}
volumeBindingMode: WaitForFirstConsumer
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: ebs}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: e2e-gp3
  resources: {requests: {storage: 1Gi}}
VOLUME
volume_pod() {
  local pod=${1:-writer} claim=${2:-data}
  kubectl apply -f - >>"$LOG" <<POD
apiVersion: v1
kind: Pod
metadata: {name: $pod, namespace: ebs}
spec:
  terminationGracePeriodSeconds: 1
  containers:
  - name: writer
    image: $AWS_CLI_IMAGE
    command: [sleep, infinity]
    volumeMounts: [{name: data, mountPath: /data}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: $claim}}]
POD
  kubectl -n ebs wait pod "$pod" --for=condition=Ready --timeout=240s >>"$LOG" 2>&1 || {
    kubectl -n ebs describe pod "$pod"
    kubectl -n ebs describe pvc "$claim"
    kubectl get volumeattachments -o yaml | tail -n 40
    kubectl -n kube-system logs -l app=ebs-csi-controller -c ebs-plugin --tail 40 || true
    kubectl -n kube-system logs -l app=ebs-csi-node -c ebs-plugin --tail 40 || true
    our_loops
    fail "the pod with the EBS volume did not become ready"
  }
}
in_pod() { kubectl -n ebs exec writer -- "$@"; }
marker_is_back() { [[ $(in_pod cat /data/marker) == "$MARKER" ]]; }

volume_pod
MARKER="marker-$RANDOM$RANDOM"
in_pod sh -c "echo $MARKER >/data/marker && sync"
[[ $(in_pod cat /proc/mounts | grep ' /data ') == *" ext4 "* ]] || fail "/data is not the volume: $(in_pod cat /proc/mounts)"
loops_are 1 || fail "one volume is attached and the loop devices are [$(our_loops)]"
say "the EBS CSI driver formatted and mounted the loop-backed volume: $(our_loops)"

kubectl -n ebs delete pod writer --wait >>"$LOG"
wait_for 60 volume_attachments_are 0 || fail "the volume was not detached"
wait_for 15 loops_are 0 || fail "a loop device outlived the detach: $(our_loops)"
volume_pod
marker_is_back || fail "the data did not survive a detach and an attach"
say "a detach releases the loop device, and the next attach finds the data"

# The provisioner is killed while the volume is attached, and the volume is detached meanwhile.
# kubectl's token is checked by the provisioner's webhook, so the cluster's own admin asks.
as_cluster_admin() { docker exec "eks-$REGION-$CLUSTER-control-plane" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
nothing_is_attached() { local left; left=$(as_cluster_admin get volumeattachments -o name) && [[ -z $left ]]; }
stop_provisioner -KILL
as_cluster_admin -n ebs delete pod writer --wait >>"$LOG"
wait_for 60 nothing_is_attached || fail "the volume was not detached while the provisioner was down"
loops_are 1 || fail "the check needs a loop device left behind, and there are [$(our_loops)]"
start_provisioner
wait_for 30 loops_are 0 || fail "a restarted provisioner left a loop device: $(our_loops)"
wait_for 60 kubectl get namespace ebs || fail "the restarted provisioner does not authenticate kubectl"
volume_pod
marker_is_back || fail "the data did not survive the provisioner's restart"
say "a provisioner that was killed releases what it left behind"

NODE=$(kubectl -n ebs get pod writer -o jsonpath='{.spec.nodeName}')
INSTANCE=$(kubectl get node "$NODE" -o jsonpath='{.spec.providerID}')
INSTANCE=${INSTANCE##*/}
CONTAINER=eks-$REGION-$CLUSTER-$INSTANCE
node_ready_is() { [[ $(kubectl get node "$NODE" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}') == "$1" ]]; }
docker kill "$CONTAINER" >>"$LOG"
wait_for 30 loops_are 0 || fail "a loop device outlived its node container: $(our_loops)"
say "a node container that dies releases its loop device"
wait_for 60 node_ready_is Unknown || fail "the API server did not notice the dead node"
docker start "$CONTAINER" >>"$LOG"
wait_for 60 loops_are 1 || fail "the node came back without its volume"
wait_for 90 node_ready_is True || fail "the node did not come back"
kubectl -n ebs delete pod writer --wait --timeout=180s >>"$LOG"
wait_for 60 volume_attachments_are 0 || fail "the volume was not detached after the node came back"
volume_pod
marker_is_back || fail "the data did not survive the node's death"
say "the data survives the node's death"

# shellcheck source=fork/eks-provisioner/e2e-snapshots.sh
. "$(cd "$(dirname "$0")" && pwd)/e2e-snapshots.sh"

kubectl delete namespace ebs --wait --timeout=180s >>"$LOG"
wait_for 60 loops_are 0 || fail "a loop device outlived the claim: $(our_loops)"

# A directory where the device file goes makes the attach fail on the node, after the loop
# device was taken.
ZONE=$(kubectl get node "$NODE" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}')
BROKEN=$(aws ec2 create-volume --size 1 --availability-zone "$ZONE" --query VolumeId --output text)
aws ec2 wait volume-available --volume-ids "$BROKEN"
docker exec "$CONTAINER" mkdir /dev/xvdzz
aws ec2 attach-volume --volume-id "$BROKEN" --instance-id "$INSTANCE" --device /dev/xvdzz >>"$LOG"
refused_five_times() { (($(grep -c "volume $BROKEN on $CONTAINER" "$WORK/provisioner.log") >= 5)); }
wait_for 60 refused_five_times || fail "the provisioner did not report the failed attach"
# A pass takes a device and releases it, so one may be in flight. Five passes must not pile up.
(($(our_loops | grep -c .) <= 1)) || fail "failed attaches piled up loop devices: $(our_loops)"
docker exec "$CONTAINER" rmdir /dev/xvdzz
wait_for 30 loops_are 1 || fail "the attach did not recover"
wait_for 15 docker exec "$CONTAINER" test -b /dev/xvdzz || fail "the node has no device file after the attach recovered"
aws ec2 detach-volume --volume-id "$BROKEN" >>"$LOG"
wait_for 30 loops_are 0 || fail "a loop device outlived the recovered attach: $(our_loops)"
aws ec2 wait volume-available --volume-ids "$BROKEN"
aws ec2 delete-volume --volume-id "$BROKEN"
file_is_gone() { ! "${AS_ROOT[@]}" test -e "$VOLUMES/$REGION/$BROKEN.img"; }
wait_for 15 file_is_gone || fail "the file of a deleted volume was kept"
say "failed attaches pile up no loop device, and the attach recovers"
