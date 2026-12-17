// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// The emulator records a snapshot and completes it on its own clock. The data is copied here,
// by the first pass that sees the snapshot: what is written between CreateSnapshot and that
// pass is in the copy, where on AWS it is not. A client that needs the moment to be exact
// waits for the snapshot's file before it writes again.

// snapshot is an EBS snapshot, with the volume it was taken of and that volume's size.
type snapshot struct {
	ID       string
	VolumeID string
	Bytes    int64
}

// reconcileStorage runs a pass over a Region's snapshots and volumes. Snapshots come first: the
// data of a volume that was deleted, or of a snapshot that was, is still on disk then.
func reconcileStorage(ctx context.Context, host deviceHost, volumesDir, snapshotsDir string, volumes []volume, snapshots []snapshot, nodes []string) error {
	var failures []error
	if err := copyNewSnapshots(ctx, host, volumesDir, snapshotsDir, volumes, snapshots); err != nil {
		failures = append(failures, err)
	}
	if err := fillRestoredVolumes(ctx, volumesDir, snapshotsDir, volumes); err != nil {
		failures = append(failures, err)
	}
	if err := reconcileVolumes(ctx, host, volumesDir, volumes, nodes); err != nil {
		failures = append(failures, err)
	}
	known := map[string]bool{}
	for _, snapshot := range snapshots {
		known[filepath.Join(snapshotsDir, snapshot.ID+volumeFileSuffix)] = true
	}
	return errors.Join(append(failures, deleteUnknownFiles(snapshotsDir, known))...)
}

// copyNewSnapshots copies the volume of each snapshot that has no data yet. A snapshot whose
// volume has no data here is passed over, and attaching a volume created from it fails.
func copyNewSnapshots(ctx context.Context, host deviceHost, volumesDir, snapshotsDir string, volumes []volume, snapshots []snapshot) error {
	listed := map[string]volume{}
	for _, volume := range volumes {
		listed[volume.ID] = volume
	}
	var failures []error
	for _, snapshot := range snapshots {
		target := filepath.Join(snapshotsDir, snapshot.ID+volumeFileSuffix)
		if exists(target) {
			continue
		}
		source := filepath.Join(volumesDir, snapshot.VolumeID+volumeFileSuffix)
		volume, ok := listed[snapshot.VolumeID]
		if exists(source) {
			if err := copyFrozen(ctx, host, volume.Node, source, target, snapshot.Bytes); err != nil {
				failures = append(failures, fmt.Errorf("snapshot %s of %s: %w", snapshot.ID, snapshot.VolumeID, err))
			}
			continue
		}
		// A volume gets its file when it is first attached, so one without a file is empty.
		if ok && !volume.Root && volume.SnapshotID == "" {
			if err := createSparse(target, snapshot.Bytes); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// fillRestoredVolumes gives each volume created from a snapshot the snapshot's data.
func fillRestoredVolumes(ctx context.Context, volumesDir, snapshotsDir string, volumes []volume) error {
	var failures []error
	for _, volume := range volumes {
		target := filepath.Join(volumesDir, volume.ID+volumeFileSuffix)
		source := filepath.Join(snapshotsDir, volume.SnapshotID+volumeFileSuffix)
		if volume.SnapshotID == "" || volume.Root || exists(target) || !exists(source) {
			continue
		}
		if err := copyData(ctx, source, target, volume.Bytes, nil); err != nil {
			failures = append(failures, fmt.Errorf("volume %s from snapshot %s: %w", volume.ID, volume.SnapshotID, err))
		}
	}
	return errors.Join(failures...)
}

// copyFrozen copies the file of a volume with the writes of the node that mounts it held, so
// the copy is of one moment.
func copyFrozen(ctx context.Context, host deviceHost, node, source, target string, size int64) error {
	loops, err := host.loopDevices(ctx)
	if err != nil {
		return err
	}
	if node == "" || len(loops[source]) == 0 {
		return copyData(ctx, source, target, size, nil)
	}
	thaw, err := host.freeze(ctx, node, loops[source][0])
	if err != nil {
		return err
	}
	return copyData(ctx, source, target, size, thaw)
}

// partialSuffix marks a copy under way. One that is there between copies was cut short.
const partialSuffix = ".partial"

// copyData copies source to target, size bytes long, keeping its holes. The target appears
// only once the copy is whole and release, when there is one, has succeeded.
func copyData(ctx context.Context, source, target string, size int64, release func() error) error {
	partial := target + partialSuffix
	err := os.MkdirAll(filepath.Dir(target), 0o700)
	if err == nil {
		var out []byte
		out, err = exec.CommandContext(ctx, "cp", "--sparse=always", "--reflink=auto", source, partial).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("copying %s: %w: %s", source, err, bytes.TrimSpace(out))
		}
	}
	if release != nil {
		err = errors.Join(err, release())
	}
	if err == nil {
		err = os.Truncate(partial, size)
	}
	if err == nil {
		err = os.Rename(partial, target)
	}
	if err != nil {
		if removed := os.Remove(partial); removed != nil && !errors.Is(removed, os.ErrNotExist) {
			err = errors.Join(err, removed)
		}
	}
	return err
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// snapshots lists the account's snapshots in the Region.
func (p *provisioner) snapshots(ctx context.Context, region string) ([]snapshot, error) {
	var out []snapshot
	paginator := ec2.NewDescribeSnapshotsPaginator(p.ec2(region), &ec2.DescribeSnapshotsInput{OwnerIds: []string{"self"}})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing snapshots: %w", err)
		}
		for _, described := range page.Snapshots {
			out = append(out, snapshot{
				ID:       aws.ToString(described.SnapshotId),
				VolumeID: aws.ToString(described.VolumeId),
				Bytes:    int64(aws.ToInt32(described.VolumeSize)) << 30,
			})
		}
	}
	return out, nil
}

// holdWrites freezes the file system mounted from the device $1 until its standard input
// closes, which the death of the provisioner does too, or until $2 seconds pass. It says what
// it did on its first line, and fails when the time ran out.
const holdWrites = `mount=$(awk -v device="$1" '$3 == device { print $5; exit }' /proc/self/mountinfo)
if [ -z "$mount" ]; then echo unmounted; exit 0; fi
fsfreeze --freeze "$mount" || exit 1
echo frozen
timeout "$2" cat >/dev/null
held=$?
fsfreeze --unfreeze "$mount" || exit 1
exit $held`

// longestHold bounds how long the writers of a volume wait for its copy.
const longestHold = "120"

func (hostDevices) freeze(ctx context.Context, node, loop string) (func() error, error) {
	device := "7:" + strings.TrimPrefix(loop, "/dev/loop")
	var stderr bytes.Buffer
	command := exec.CommandContext(ctx, "docker", "exec", "-i", node, "sh", "-c", holdWrites, "sh", device, longestHold)
	command.Stderr = &stderr
	input, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	finish := func() error {
		if err := errors.Join(input.Close(), command.Wait()); err != nil {
			return fmt.Errorf("holding the writes to %s on %s: %w: %s", loop, node, err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	if _, err := bufio.NewReader(output).ReadString('\n'); err != nil {
		return nil, errors.Join(fmt.Errorf("the writes to %s on %s were not held: %w", loop, node, err), finish())
	}
	return finish, nil
}
