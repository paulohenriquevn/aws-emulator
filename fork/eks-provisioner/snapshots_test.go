// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// store is a volumes directory and a snapshots directory, with one pass over both.
type store struct {
	host               *fakeHost
	volumes, snapshots string
}

func newStore(t *testing.T) store {
	return store{newFakeHost("a"), t.TempDir(), t.TempDir()}
}

func (s store) pass(volumes []volume, snapshots ...snapshot) error {
	return reconcileStorage(context.Background(), s.host, s.volumes, s.snapshots, volumes, snapshots, []string{"a"})
}

func (s store) mustPass(t *testing.T, volumes []volume, snapshots ...snapshot) {
	t.Helper()
	if err := s.pass(volumes, snapshots...); err != nil {
		t.Fatal(err)
	}
}

func (s store) write(t *testing.T, id, data string) {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(s.volumes, id+".img"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func (s store) read(t *testing.T, id string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.volumes, id+".img"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(string(data), "\x00")
}

var (
	ofSource = snapshot{ID: "snap-1", VolumeID: "vol-0a", Bytes: 1 << 20}
	restored = volume{ID: "vol-0b", Bytes: 2 << 20, Node: "a", Device: "/dev/xvdab", SnapshotID: "snap-1"}
)

func TestAVolumeFromASnapshotHoldsTheDataOfThatMoment(t *testing.T) {
	s := newStore(t)
	source := attached("a")
	s.mustPass(t, []volume{source})
	s.write(t, source.ID, "before")
	s.mustPass(t, []volume{source}, ofSource)
	s.write(t, source.ID, "after!")
	s.mustPass(t, []volume{source, restored}, ofSource)

	if got := s.read(t, restored.ID); got != "before" {
		t.Errorf("the restored volume holds %q", got)
	}
	info, err := os.Stat(filepath.Join(s.volumes, restored.ID+".img"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != restored.Bytes {
		t.Errorf("the restored volume has %d bytes, want its own size %d", info.Size(), restored.Bytes)
	}
	s.write(t, restored.ID, "later!")
	s.mustPass(t, []volume{source, restored}, ofSource)
	if got := s.read(t, restored.ID); got != "later!" {
		t.Errorf("a later pass overwrote the restored volume with %q", got)
	}
}

func TestAnAttachedVolumeIsFrozenOnlyWhileItIsCopied(t *testing.T) {
	s := newStore(t)
	source := attached("a")
	s.mustPass(t, []volume{source})
	s.mustPass(t, []volume{source}, ofSource)
	s.mustPass(t, []volume{source}, ofSource)
	if s.host.freezes != 1 || s.host.frozen != 0 {
		t.Errorf("frozen %d times and %d still are, want once and none", s.host.freezes, s.host.frozen)
	}
}

func TestACopyThatWasNotFrozenToItsEndIsDiscarded(t *testing.T) {
	s := newStore(t)
	source := attached("a")
	s.mustPass(t, []volume{source})
	s.host.failThaw = errors.New("the file system was thawed early")
	if err := s.pass([]volume{source}, ofSource); err == nil {
		t.Fatal("the pass reported no failure")
	}
	left, err := os.ReadDir(s.snapshots)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("the pass kept %v", left)
	}
	s.host.failThaw = nil
	s.mustPass(t, []volume{source}, ofSource)
	if _, err := os.Stat(filepath.Join(s.snapshots, "snap-1.img")); err != nil {
		t.Errorf("the next pass did not copy the volume: %v", err)
	}
}

func TestASnapshotOutlivesItsVolume(t *testing.T) {
	s := newStore(t)
	s.mustPass(t, []volume{attached("a")})
	s.write(t, "vol-0a", "before")
	// The volume is deleted before the pass that first sees the snapshot.
	s.mustPass(t, nil, ofSource)
	s.mustPass(t, []volume{restored}, ofSource)
	if got := s.read(t, restored.ID); got != "before" {
		t.Errorf("the restored volume holds %q", got)
	}
}

func TestAVolumeKeepsItsDataWhenItsSnapshotIsDeleted(t *testing.T) {
	s := newStore(t)
	s.mustPass(t, []volume{attached("a")})
	s.write(t, "vol-0a", "before")
	s.mustPass(t, []volume{attached("a")}, ofSource)
	unattached := restored
	unattached.Node, unattached.Device = "", ""
	// Created from the snapshot, which is gone by the time the next pass lists it.
	s.mustPass(t, []volume{unattached})
	if _, err := os.Stat(filepath.Join(s.snapshots, "snap-1.img")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data of a deleted snapshot was kept: %v", err)
	}
	s.mustPass(t, []volume{restored})
	if got := s.read(t, restored.ID); got != "before" {
		t.Errorf("the restored volume holds %q", got)
	}
}

func TestAVolumeIsNotAttachedWithoutItsSnapshotsData(t *testing.T) {
	root := volume{ID: "vol-0a", Bytes: 1 << 20, Root: true}
	for name, volumes := range map[string][]volume{
		"when the source volume is unknown":       {restored},
		"when the source is an instance's system": {root, restored},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			err := s.pass(volumes, ofSource)
			if err == nil || !strings.Contains(err.Error(), "snap-1") {
				t.Errorf("the failure does not name the snapshot: %v", err)
			}
			if len(s.host.loops) != 0 || len(s.host.nodes["a"]) != 0 {
				t.Errorf("the volume was attached: %v %v", s.host.loops, s.host.nodes["a"])
			}
		})
	}
}

func TestASnapshotOfAVolumeNeverAttachedIsEmpty(t *testing.T) {
	s := newStore(t)
	s.mustPass(t, []volume{attached(""), restored}, ofSource)
	if got := s.read(t, restored.ID); got != "" {
		t.Errorf("the restored volume holds %q", got)
	}
}

func TestACopyCutShortIsRemoved(t *testing.T) {
	s := newStore(t)
	left := filepath.Join(s.snapshots, "snap-9.img.partial")
	if err := os.WriteFile(left, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.mustPass(t, nil)
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pass kept the copy a killed provisioner left: %v", err)
	}
}
