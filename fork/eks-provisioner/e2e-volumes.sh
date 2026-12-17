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
# The chart's images come from ECR Public, pinned by digest in fork/ci/images.env, and are
# loaded into the nodes before the chart runs. ECR_PUBLIC_COPIES names where the host pulls
# them from, which in CI is the GHCR owner that holds a copy of each, because ECR Public
# throttles GitHub's runners.
[[ $EBS_CSI_PINS == *"/aws-ebs-csi-driver:v1.${EBS_CSI_CHART_VERSION#2.}@"* ]] ||
  fail "fork/ci/images.env does not pin the driver image of the chart $EBS_CSI_CHART_VERSION"
for pin in $EBS_CSI_PINS; do
  image=${pin%@*}
  pull=$pin
  [[ -z ${ECR_PUBLIC_COPIES:-} ]] || pull=$ECR_PUBLIC_COPIES/${pin##*/}
  preload_image "$image" "$pull"
done
say "the EBS CSI driver images are loaded into the nodes"
helm upgrade --install aws-ebs-csi-driver aws-ebs-csi-driver --version "$EBS_CSI_CHART_VERSION" \
  --repo https://kubernetes-sigs.github.io/aws-ebs-csi-driver --namespace kube-system \
  --set controller.replicaCount=1 --set controller.region="$REGION" --set node.metadataSources=kubernetes \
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
