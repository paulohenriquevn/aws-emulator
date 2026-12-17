// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeHost keeps the loop devices and the nodes' device files in memory.
type fakeHost struct {
	loops     map[string]string            // loop device -> backing file
	nodes     map[string]map[string]string // node container -> device path -> loop device
	failNode  error
	failThaw  error
	freezes   int
	frozen    int
	attaches  int
	nextMinor int
}

func newFakeHost(nodes ...string) *fakeHost {
	host := &fakeHost{loops: map[string]string{}, nodes: map[string]map[string]string{}}
	for _, node := range nodes {
		host.nodes[node] = map[string]string{}
	}
	return host
}

func (h *fakeHost) loopDevices(context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	for loop, file := range h.loops {
		out[file] = append(out[file], loop)
	}
	return out, nil
}

func (h *fakeHost) attachLoop(_ context.Context, file string) (string, error) {
	h.attaches++
	loop := fmt.Sprintf("/dev/loop%d", h.nextMinor)
	h.nextMinor++
	h.loops[loop] = file
	return loop, nil
}

func (h *fakeHost) detachLoop(_ context.Context, loop string) error {
	delete(h.loops, loop)
	return nil
}

func (h *fakeHost) nodeDevices(_ context.Context, node string) (map[string]string, error) {
	out := map[string]string{}
	for path, loop := range h.nodes[node] {
		out[path] = loop
	}
	return out, nil
}

func (h *fakeHost) addNodeDevice(_ context.Context, node, path, loop string) error {
	if h.failNode != nil {
		return h.failNode
	}
	h.nodes[node][path] = loop
	return nil
}

func (h *fakeHost) removeNodeDevice(_ context.Context, node, path string) error {
	delete(h.nodes[node], path)
	return nil
}

func (h *fakeHost) freeze(context.Context, string, string) (func() error, error) {
	h.freezes++
	h.frozen++
	return func() error { h.frozen--; return h.failThaw }, nil
}

func attached(node string) volume {
	return volume{ID: "vol-0a", Bytes: 1 << 20, Node: node, Device: "/dev/xvdaa"}
}

func reconcile(t *testing.T, host *fakeHost, dir string, volumes []volume, nodes ...string) error {
	t.Helper()
	return reconcileVolumes(context.Background(), host, dir, volumes, nodes)
}

func TestAnAttachedVolumeIsADeviceOnItsNode(t *testing.T) {
	dir, host := t.TempDir(), newFakeHost("a", "b")
	if err := reconcile(t, host, dir, []volume{attached("a")}, "a", "b"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "vol-0a.img")
	if want := map[string]string{"/dev/loop0": file}; !reflect.DeepEqual(host.loops, want) {
		t.Fatalf("loops are %v, want %v", host.loops, want)
	}
	if host.nodes["a"]["/dev/xvdaa"] != "/dev/loop0" || len(host.nodes["b"]) != 0 {
		t.Fatalf("node devices are %v", host.nodes)
	}
	if info, err := os.Stat(file); err != nil || info.Size() != 1<<20 {
		t.Fatalf("the backing file is %v, %v", info, err)
	}
	if err := reconcile(t, host, dir, []volume{attached("a")}, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if host.attaches != 1 {
		t.Fatalf("a second pass attached again: %d loop devices were taken", host.attaches)
	}
}

func TestALoopDeviceIsReleased(t *testing.T) {
	detached := attached("")
	detached.Device = ""
	for name, test := range map[string]struct {
		volumes  []volume
		nodes    []string
		keepFile bool
	}{
		"when the volume is detached":           {[]volume{detached}, []string{"a"}, true},
		"when the node container is gone":       {[]volume{attached("a")}, nil, true},
		"when the volume is deleted":            {nil, []string{"a"}, false},
		"when the volume and the node are gone": {nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir, host := t.TempDir(), newFakeHost("a")
			if err := reconcile(t, host, dir, []volume{attached("a")}, "a"); err != nil {
				t.Fatal(err)
			}
			if err := reconcile(t, host, dir, test.volumes, test.nodes...); err != nil {
				t.Fatal(err)
			}
			if len(host.loops) != 0 {
				t.Errorf("loop devices leaked: %v", host.loops)
			}
			if len(test.nodes) > 0 && len(host.nodes["a"]) != 0 {
				t.Errorf("the node kept %v", host.nodes["a"])
			}
			if _, err := os.Stat(filepath.Join(dir, "vol-0a.img")); (err == nil) != test.keepFile {
				t.Errorf("backing file kept: %v, want %v", err == nil, test.keepFile)
			}
		})
	}
}

func TestAFailedAttachReleasesItsLoopDevice(t *testing.T) {
	dir, host := t.TempDir(), newFakeHost("a")
	host.failNode = errors.New("mknod: File exists")
	for range 3 {
		err := reconcile(t, host, dir, []volume{attached("a")}, "a")
		if err == nil || !strings.Contains(err.Error(), "File exists") {
			t.Fatalf("the failure is not reported: %v", err)
		}
		if len(host.loops) != 0 {
			t.Fatalf("loop devices leaked: %v", host.loops)
		}
	}
	host.failNode = nil
	if err := reconcile(t, host, dir, []volume{attached("a")}, "a"); err != nil || len(host.loops) != 1 {
		t.Fatalf("the attach did not recover: %v, loops %v", err, host.loops)
	}
}

func TestAVolumeMovesBetweenNodesOnOneLoopDevice(t *testing.T) {
	dir, host := t.TempDir(), newFakeHost("a", "b")
	for _, node := range []string{"a", "b"} {
		if err := reconcile(t, host, dir, []volume{attached(node)}, "a", "b"); err != nil {
			t.Fatal(err)
		}
	}
	if len(host.loops) != 1 || len(host.nodes["a"]) != 0 || len(host.nodes["b"]) != 1 {
		t.Fatalf("loops %v, nodes %v", host.loops, host.nodes)
	}
}

func TestOtherLoopDevicesOfTheHostAreLeftAlone(t *testing.T) {
	dir, host := t.TempDir(), newFakeHost("a")
	host.loops["/dev/loop9"] = "/var/lib/snapd/snaps/core.snap"
	host.loops["/dev/loop8"] = filepath.Join(dir+"-of-another-provisioner", "vol-0a.img")
	if err := reconcile(t, host, dir, nil, "a"); err != nil {
		t.Fatal(err)
	}
	if len(host.loops) != 2 {
		t.Fatalf("a loop device of something else was detached: %v", host.loops)
	}
}

func TestADuplicateLoopDeviceIsReleased(t *testing.T) {
	dir, host := t.TempDir(), newFakeHost("a")
	if err := reconcile(t, host, dir, []volume{attached("a")}, "a"); err != nil {
		t.Fatal(err)
	}
	host.loops["/dev/loop7"] = filepath.Join(dir, "vol-0a.img")
	if err := reconcile(t, host, dir, []volume{attached("a")}, "a"); err != nil {
		t.Fatal(err)
	}
	if len(host.loops) != 1 {
		t.Fatalf("loops are %v", host.loops)
	}
}

func TestADeviceNameThatIsNotADevicePathIsRefused(t *testing.T) {
	for _, device := range []string{"", "xvdaa", "/dev/../etc/passwd", "/dev/loop3", "/dev/sd a", "/dev/mapper/x"} {
		dir, host := t.TempDir(), newFakeHost("a")
		bad := attached("a")
		bad.Device = device
		if err := reconcile(t, host, dir, []volume{bad}, "a"); err == nil {
			t.Errorf("%q was accepted", device)
		}
		if len(host.loops) != 0 {
			t.Errorf("%q leaked %v", device, host.loops)
		}
	}
}

func TestLosetupOutputIsReadByBackingFile(t *testing.T) {
	got := parseLoops("/dev/loop0 /state/vol-0a.img\n/dev/loop1 /state/vol-0b.img (deleted)\n/dev/loop2 /a b.img\n\n")
	want := map[string][]string{"/state/vol-0a.img": {"/dev/loop0"}, "/state/vol-0b.img": {"/dev/loop1"}, "/a b.img": {"/dev/loop2"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOnlyLoopBackedNodeDevicesAreRead(t *testing.T) {
	// stat prints the major and the minor in hexadecimal; 7 is the loop driver's major.
	got := parseNodeDevices("/dev/loop0 7 0\n/dev/xvdaa 7 1f\n/dev/sda 8 0\n")
	if want := map[string]string{"/dev/xvdaa": "/dev/loop31"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
