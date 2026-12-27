// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// An attached EBS volume is a block device on its instance. Here it is a sparse file in the
// state directory behind a loop device, and the node container of the instance gets a device
// file of the loop device under the name AttachVolume gave. The EBS CSI driver looks for that
// name first, and accepts a device that reports no volume ID as its serial, as a loop device
// does.
//
// Loop devices belong to the host's kernel, which every cluster on the host shares, so a pass
// keeps no list of its own: it reads the host's loop devices and releases each one that backs
// a file of this provisioner and no running node needs. That covers a detach, a node container
// that died, a failed attach and a provisioner that was killed.

// volume is an EBS volume, with the node container and the device name it is attached under,
// both empty when it is attached to no node.
type volume struct {
	ID     string
	Bytes  int64
	Node   string
	Device string
	// SnapshotID is the snapshot the volume was created from, if any.
	SnapshotID string
	// Root says the volume is the root volume of an instance, whose data is the node
	// container's own file system and not in a file here.
	Root bool
}

// deviceHost is what the host and the node containers hold.
type deviceHost interface {
	// loopDevices are the host's loop devices by backing file.
	loopDevices(ctx context.Context) (map[string][]string, error)
	attachLoop(ctx context.Context, file string) (string, error)
	detachLoop(ctx context.Context, loop string) error
	// nodeDevices are the device files in a node that a loop device backs, by path.
	nodeDevices(ctx context.Context, node string) (map[string]string, error)
	addNodeDevice(ctx context.Context, node, path, loop string) error
	removeNodeDevice(ctx context.Context, node, path string) error
	// freeze holds the writes of the file system a node mounts from a loop device until the
	// returned function is called, which fails when the writes were let go before that. A
	// loop device that is not mounted needs no hold.
	freeze(ctx context.Context, node, loop string) (thaw func() error, err error)
}

const volumeFileSuffix = ".img"

// deviceName is a name EC2 attaches a volume under. /dev/loop<n> is not one, and would shadow
// the node's own loop devices.
var deviceName = regexp.MustCompile(`^/dev/(sd|xvd|hd)[a-z0-9]+$`)

// reconcileVolumes makes the loop devices over the files in dir, and the device files in the
// running node containers, match the attachments of volumes. volumes is every volume of the
// Region: the file of one that is not in it is deleted.
func reconcileVolumes(ctx context.Context, host deviceHost, dir string, volumes []volume, nodes []string) error {
	loops, err := host.loopDevices(ctx)
	if err != nil {
		return err
	}
	var failures []error
	wanted := map[string]map[string]string{} // node -> device path -> backing file
	known, attachedFiles := map[string]bool{}, map[string]bool{}
	var attachments []volume
	for _, volume := range volumes {
		file := filepath.Join(dir, volume.ID+volumeFileSuffix)
		known[file] = true
		if volume.Node == "" || !slices.Contains(nodes, volume.Node) {
			continue
		}
		if !deviceName.MatchString(volume.Device) {
			failures = append(failures, fmt.Errorf("volume %s is attached as %q, which is not a device name", volume.ID, volume.Device))
			continue
		}
		if wanted[volume.Node] == nil {
			wanted[volume.Node] = map[string]string{}
		}
		wanted[volume.Node][volume.Device] = file
		attachedFiles[file] = true
		attachments = append(attachments, volume)
	}

	// Device files go first, so a node never keeps one whose loop device was released and
	// may back something else by now.
	present := map[string]map[string]string{}
	for _, node := range nodes {
		devices, err := host.nodeDevices(ctx, node)
		if err != nil {
			return errors.Join(append(failures, err)...)
		}
		present[node] = devices
		for path, loop := range devices {
			if file, ok := wanted[node][path]; ok && len(loops[file]) > 0 && loops[file][0] == loop {
				continue
			}
			if err := host.removeNodeDevice(ctx, node, path); err != nil {
				failures = append(failures, err)
				continue
			}
			delete(devices, path)
		}
	}
	for file, devices := range loops {
		if filepath.Dir(file) != filepath.Clean(dir) {
			continue
		}
		if attachedFiles[file] {
			devices = devices[1:]
		}
		for _, loop := range devices {
			if err := host.detachLoop(ctx, loop); err != nil {
				failures = append(failures, err)
			}
		}
	}
	for _, volume := range attachments {
		if err := attachVolume(ctx, host, dir, volume, loops, present[volume.Node]); err != nil {
			failures = append(failures, err)
		}
	}
	if err := deleteUnknownFiles(dir, known); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// attachVolume gives a volume its loop device and its node the device file. A loop device this
// call took is released when the node does not get the file.
func attachVolume(ctx context.Context, host deviceHost, dir string, volume volume, loops map[string][]string, present map[string]string) error {
	file := filepath.Join(dir, volume.ID+volumeFileSuffix)
	if len(loops[file]) > 0 && present[volume.Device] == loops[file][0] {
		return nil
	}
	taken := len(loops[file]) == 0
	if taken {
		if _, err := os.Stat(file); err != nil && volume.SnapshotID != "" {
			return fmt.Errorf("volume %s: the data of its snapshot %s is not here", volume.ID, volume.SnapshotID)
		}
		if err := createSparse(file, volume.Bytes); err != nil {
			return err
		}
		loop, err := host.attachLoop(ctx, file)
		if err != nil {
			return fmt.Errorf("volume %s: %w", volume.ID, err)
		}
		loops[file] = []string{loop}
	}
	loop := loops[file][0]
	if err := host.addNodeDevice(ctx, volume.Node, volume.Device, loop); err != nil {
		err = fmt.Errorf("volume %s on %s: %w", volume.ID, volume.Node, err)
		if taken {
			err = errors.Join(err, host.detachLoop(context.WithoutCancel(ctx), loop))
		}
		return err
	}
	return nil
}

// createSparse creates the backing file of a volume. A file that exists holds the volume's
// data and is left as it is.
func createSparse(path string, size int64) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(file.Truncate(size), file.Close())
}

func deleteUnknownFiles(dir string, known map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if known[path] || !strings.HasSuffix(path, volumeFileSuffix) && !strings.HasSuffix(path, partialSuffix) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// reconcileRegionVolumes runs a pass over the Region's volumes and the node containers that
// are running.
func (p *provisioner) reconcileRegionVolumes(ctx context.Context, region string) error {
	var refused []error
	byInstance := map[string]string{}
	// remote are the instances whose node runs on another machine: a volume is a loop device
	// of this host's kernel, which a container there cannot open.
	remote := map[string]dockerEngine{}
	for _, engine := range p.zones.engines() {
		if _, down := p.enginesDown[engine]; down {
			continue
		}
		listed, err := dockerOn(ctx, engine, "ps", "--filter", "label="+instanceLabel, "--filter", "name=^"+kindName(region, ""),
			"--format", `{{.Label "`+instanceLabel+`"}} {{.Names}}`)
		if err != nil {
			if !engine.remote() {
				return err
			}
			// A remote engine only tells which attachments to refuse; this host's volumes are
			// still served while it is unreachable.
			refused = append(refused, fmt.Errorf("listing the nodes on %s: %w", engine, err))
			continue
		}
		for _, line := range strings.Split(listed, "\n") {
			id, container, ok := strings.Cut(strings.TrimSpace(line), " ")
			// Another provisioner on the host may run nodes too; its clusters have no state here.
			if !ok || !p.provisioned(region, strings.TrimSuffix(strings.TrimPrefix(container, kindName(region, "")), "-"+id)) {
				continue
			}
			if engine.remote() {
				remote[id] = engine
				continue
			}
			byInstance[id] = container
		}
	}
	nodes := make([]string, 0, len(byInstance))
	for _, container := range byInstance {
		nodes = append(nodes, container)
	}
	slices.Sort(nodes)

	var volumes []volume
	paginator := ec2.NewDescribeVolumesPaginator(p.ec2(region), &ec2.DescribeVolumesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("listing volumes: %w", err)
		}
		for _, described := range page.Volumes {
			read, err := regionVolume(described, byInstance, remote)
			if err != nil {
				refused = append(refused, err)
			}
			volumes = append(volumes, read)
		}
	}
	// After the volumes, so the snapshot of a volume just listed is in the list.
	snapshots, err := p.snapshots(ctx, region)
	if err != nil {
		return err
	}
	err = reconcileStorage(ctx, hostDevices{}, filepath.Join(p.stateDir, "volumes", region),
		filepath.Join(p.stateDir, "snapshots", region), volumes, snapshots, nodes)
	return errors.Join(append([]error{err}, refused...)...)
}

// regionVolume reads a volume of the Region. One attached to an instance of a remote zone is
// kept with no node, so its data stays, and comes back with the error that reports it.
func regionVolume(described ec2types.Volume, byInstance map[string]string, remote map[string]dockerEngine) (volume, error) {
	return attachmentOf(described, byInstance), refuseRemoteAttachment(described, remote)
}

// refuseRemoteAttachment fails a volume attached to an instance of a remote zone, other than
// the instance's root volume, instead of leaving it attached in EC2 and missing on the node.
func refuseRemoteAttachment(described ec2types.Volume, remote map[string]dockerEngine) error {
	for _, attachment := range described.Attachments {
		if aws.ToBool(attachment.DeleteOnTermination) {
			continue
		}
		if engine, ok := remote[aws.ToString(attachment.InstanceId)]; ok {
			return fmt.Errorf("volume %s is attached to instance %s, whose node runs on %s: EBS volumes are loop devices of this host and reach only its own nodes", aws.ToString(described.VolumeId), aws.ToString(attachment.InstanceId), engine)
		}
	}
	return nil
}

// attachmentOf reads a volume and the node it is attached to. The root volume of an instance
// is the node container's own file system, so it gets no device.
func attachmentOf(described ec2types.Volume, byInstance map[string]string) volume {
	out := volume{ID: aws.ToString(described.VolumeId), Bytes: int64(aws.ToInt32(described.Size)) << 30, SnapshotID: aws.ToString(described.SnapshotId)}
	for _, attachment := range described.Attachments {
		if aws.ToBool(attachment.DeleteOnTermination) {
			out.Root = true
			continue
		}
		switch attachment.State {
		case ec2types.VolumeAttachmentStateAttaching, ec2types.VolumeAttachmentStateAttached, ec2types.VolumeAttachmentStateBusy:
			if node := byInstance[aws.ToString(attachment.InstanceId)]; node != "" {
				out.Node, out.Device = node, aws.ToString(attachment.Device)
			}
		}
	}
	return out
}

// hostDevices drives losetup on the host and the device files of the node containers. It needs
// root.
type hostDevices struct{}

func (hostDevices) loopDevices(ctx context.Context) (map[string][]string, error) {
	out, err := losetup(ctx, "--list", "--noheadings", "--raw", "--output", "NAME,BACK-FILE")
	if err != nil {
		return nil, err
	}
	return parseLoops(out), nil
}

// parseLoops reads `losetup --list --raw`, where a backing file that was deleted is marked.
func parseLoops(out string) map[string][]string {
	loops := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		loop, file, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		file = strings.TrimSuffix(strings.ReplaceAll(file, `\x20`, " "), " (deleted)")
		loops[file] = append(loops[file], loop)
	}
	return loops
}

func (hostDevices) attachLoop(ctx context.Context, file string) (string, error) {
	return losetup(ctx, "--find", "--show", file)
}

func (hostDevices) detachLoop(ctx context.Context, loop string) error {
	_, err := losetup(ctx, "--detach", loop)
	return err
}

func losetup(ctx context.Context, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, "losetup", args...)
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("losetup %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

const listBlockDevices = `for d in /dev/*; do if [ -b "$d" ]; then stat -c '%n %t %T' "$d"; fi; done`

func (hostDevices) nodeDevices(ctx context.Context, node string) (map[string]string, error) {
	out, err := docker(ctx, "exec", node, "sh", "-c", listBlockDevices)
	if err != nil {
		return nil, err
	}
	return parseNodeDevices(out), nil
}

// parseNodeDevices reads `stat -c '%n %t %T'` and keeps the device files a loop device backs
// under another name: the node's own /dev/loop<n> are not volumes.
func parseNodeDevices(out string) map[string]string {
	devices := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[1] != "7" || !deviceName.MatchString(fields[0]) {
			continue
		}
		if minor, err := strconv.ParseUint(fields[2], 16, 32); err == nil {
			devices[fields[0]] = "/dev/loop" + strconv.FormatUint(minor, 10)
		}
	}
	return devices
}

func (hostDevices) addNodeDevice(ctx context.Context, node, path, loop string) error {
	minor := strings.TrimPrefix(loop, "/dev/loop")
	_, err := docker(ctx, "exec", node, "mknod", "-m", "0660", path, "b", "7", minor)
	return err
}

func (hostDevices) removeNodeDevice(ctx context.Context, node, path string) error {
	_, err := docker(ctx, "exec", node, "rm", "-f", path)
	return err
}
