// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

const remoteZones = `{"zones": {"us-east-1c": {"docker_host": "ssh://provisioner@10.78.0.2", "gateway": "10.40.0.3", "ip_range": "10.40.255.192/27"}}}`

// fakeDocker replaces the Docker CLI for one test: answer gets each command's arguments and
// gives its output; every command is kept in the returned slice.
func fakeDocker(t *testing.T, answer func(args []string) (string, error)) *[][]string {
	t.Helper()
	var calls [][]string
	previous := runDocker
	runDocker = func(_ context.Context, _ string, _ bool, args []string) (string, error) {
		calls = append(calls, args)
		return answer(args)
	}
	t.Cleanup(func() { runDocker = previous })
	return &calls
}

func mustZones(t *testing.T, raw string) zoneHosts {
	t.Helper()
	zones, err := parseZoneHosts([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return zones
}

func TestAZoneInTheMapRunsOnItsEngineAndAnyOtherZoneRunsHere(t *testing.T) {
	zones := mustZones(t, remoteZones)
	if got := zones.engineFor("us-east-1c"); got.host != "ssh://provisioner@10.78.0.2" {
		t.Errorf("us-east-1c runs on %q", got.host)
	}
	if got := zones.engineFor("us-east-1a"); got.remote() {
		t.Errorf("us-east-1a runs on %q", got.host)
	}
	if engines := zones.engines(); len(engines) != 2 || engines[0].remote() || !engines[1].remote() {
		t.Errorf("the engines are %v", engines)
	}
}

func TestZoneHostsThatCannotWorkAreRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"no zones object":    `{}`,
		"an unknown field":   `{"zones": {}, "mtu": 1370}`,
		"a socket engine":    `{"zones": {"us-east-1c": {"docker_host": "unix:///var/run/docker.sock", "gateway": "10.40.0.3", "ip_range": "10.40.255.192/27"}}}`,
		"no gateway":         `{"zones": {"us-east-1c": {"docker_host": "ssh://h", "ip_range": "10.40.255.192/27"}}}`,
		"an unaligned block": `{"zones": {"us-east-1c": {"docker_host": "ssh://h", "gateway": "10.40.0.3", "ip_range": "10.40.255.193/27"}}}`,
		"one machine, two zones": `{"zones": {
			"us-east-1c": {"docker_host": "ssh://h", "gateway": "10.40.0.3", "ip_range": "10.40.255.192/27"},
			"us-east-1d": {"docker_host": "ssh://h", "gateway": "10.40.16.3", "ip_range": "10.40.255.160/27"}}}`,
		"overlapping blocks": `{"zones": {
			"us-east-1c": {"docker_host": "ssh://h", "gateway": "10.40.0.3", "ip_range": "10.40.255.192/27"},
			"us-east-1d": {"docker_host": "ssh://g", "gateway": "10.40.16.3", "ip_range": "10.40.255.192/28"}}}`,
		"a gateway inside another zone's block": `{"zones": {
			"us-east-1c": {"docker_host": "ssh://h", "gateway": "10.40.255.170", "ip_range": "10.40.255.192/27"},
			"us-east-1d": {"docker_host": "ssh://g", "gateway": "10.40.16.3", "ip_range": "10.40.255.160/27"}}}`,
		"the same gateway": `{"zones": {
			"us-east-1c": {"docker_host": "ssh://h", "gateway": "10.40.0.3", "ip_range": "10.40.255.192/27"},
			"us-east-1d": {"docker_host": "ssh://g", "gateway": "10.40.0.3", "ip_range": "10.40.255.160/27"}}}`,
	} {
		if _, err := parseZoneHosts([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRemoteZonesNeedTheMTUTheTunnelCarries(t *testing.T) {
	zones := mustZones(t, remoteZones)
	if err := checkNetworkMTU(zones, 0); err == nil {
		t.Error("remote zones without an MTU were accepted")
	}
	if err := checkNetworkMTU(zones, 1370); err != nil {
		t.Error(err)
	}
	if err := checkNetworkMTU(zoneHosts{}, 0); err != nil {
		t.Error(err)
	}
	if err := checkNetworkMTU(zoneHosts{}, 100); err == nil {
		t.Error("an MTU of 100 was accepted")
	}
}

func TestARemoteZoneMustNotTakeAnAddressOfTheVpcOrOfAnInstance(t *testing.T) {
	cidr := netip.MustParsePrefix("10.40.0.0/16")
	subnets := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/20"), netip.MustParsePrefix("10.40.128.0/20")}
	local := netip.MustParsePrefix("10.40.255.224/27")
	fits := zoneHost{DockerHost: "ssh://h", Gateway: netip.MustParseAddr("10.40.0.3"), IPRange: netip.MustParsePrefix("10.40.255.192/27")}
	if err := fits.checkFits("us-east-1c", cidr, local, subnets); err != nil {
		t.Fatalf("a reserved address and a free block were refused: %v", err)
	}
	for name, host := range map[string]zoneHost{
		"the VPC's own gateway":          {Gateway: netip.MustParseAddr("10.40.0.1"), IPRange: fits.IPRange},
		"an address EC2 hands out":       {Gateway: netip.MustParseAddr("10.40.0.10"), IPRange: fits.IPRange},
		"a gateway outside the VPC":      {Gateway: netip.MustParseAddr("10.41.0.3"), IPRange: fits.IPRange},
		"the VPC's network address":      {Gateway: netip.MustParseAddr("10.40.0.0"), IPRange: fits.IPRange},
		"an address of the local block":  {Gateway: netip.MustParseAddr("10.40.255.230"), IPRange: fits.IPRange},
		"the local engine's block":       {Gateway: fits.Gateway, IPRange: netip.MustParsePrefix("10.40.255.224/28")},
		"a block inside a subnet":        {Gateway: fits.Gateway, IPRange: netip.MustParsePrefix("10.40.128.0/27")},
		"a block outside the VPC":        {Gateway: fits.Gateway, IPRange: netip.MustParsePrefix("10.41.255.192/27")},
		"a block wider than the VPC has": {Gateway: fits.Gateway, IPRange: netip.MustParsePrefix("10.0.0.0/8")},
	} {
		if err := host.checkFits("us-east-1c", cidr, local, subnets); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheVpcNetworkIsCreatedWithTheMTUTheProvisionerRunsWith(t *testing.T) {
	cidr := netip.MustParsePrefix("10.40.0.0/16")
	subnets := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/20")}
	for _, mtu := range []int{1370, 0} {
		calls := fakeDocker(t, func([]string) (string, error) { return "", nil })
		if _, err := vpcNetwork(context.Background(), "vpc-1", cidr, subnets, mtu); err != nil {
			t.Fatal(err)
		}
		created := (*calls)[len(*calls)-1]
		if created[0] != "network" || created[1] != "create" {
			t.Fatalf("the last command is %v", created)
		}
		hasMTU := slices.Contains(created, "com.docker.network.driver.mtu=1370")
		if hasMTU != (mtu == 1370) {
			t.Errorf("with --vpc-network-mtu %d the network is created with %v", mtu, created)
		}
		if mtu == 0 && strings.Contains(strings.Join(created, " "), "driver.mtu") {
			t.Errorf("with no MTU the network still sets one: %v", created)
		}
	}
}

func TestAVpcNetworkAdoptedWithAnotherMTUIsRefused(t *testing.T) {
	cidr := netip.MustParsePrefix("10.40.0.0/16")
	for mtu, want := range map[string]bool{"<no value>": false, "1500": false, "1370": true} {
		fakeDocker(t, func(args []string) (string, error) {
			switch {
			case args[1] == "ls":
				return "bridge vpc", nil
			case args[2] == "vpc" && strings.Contains(args[4], ".Subnet"):
				return "10.40.0.0/16 ", nil
			case args[2] == "vpc":
				return "10.40.0.1 " + mtu, nil
			}
			return "", nil
		})
		name, err := vpcNetwork(context.Background(), "vpc-1", cidr, nil, 1370)
		if want && (err != nil || name != "vpc") {
			t.Errorf("MTU %s: %q, %v", mtu, name, err)
		}
		if !want && err == nil {
			t.Errorf("a network with MTU %s was adopted for --vpc-network-mtu 1370", mtu)
		}
	}
}

func TestTheRemoteNetworkIsMadeOnTheZonesEngineWithTheZonesGateway(t *testing.T) {
	host := mustZones(t, remoteZones)["us-east-1c"]
	engine := dockerEngine{host: host.DockerHost}
	calls := fakeDocker(t, func([]string) (string, error) { return "", nil })
	if _, err := remoteVPCNetwork(context.Background(), engine, "vpc-1", netip.MustParsePrefix("10.40.0.0/16"), host, 1370); err != nil {
		t.Fatal(err)
	}
	for _, call := range *calls {
		if call[0] != "--host" || call[1] != host.DockerHost {
			t.Errorf("a command ran on another engine: %v", call)
		}
	}
	created := strings.Join((*calls)[len(*calls)-1], " ")
	for _, want := range []string{"network create", "--gateway 10.40.0.3", "--ip-range 10.40.255.192/27", "--subnet 10.40.0.0/16", "com.docker.network.driver.mtu=1370"} {
		if !strings.Contains(created, want) {
			t.Errorf("the remote network lacks %q: %s", want, created)
		}
	}
}

func TestARemoteNetworkWithAnotherGatewayIsRefused(t *testing.T) {
	host := mustZones(t, remoteZones)["us-east-1c"]
	fakeDocker(t, func(args []string) (string, error) {
		args = args[2:]
		switch {
		case args[1] == "ls":
			return "vpc", nil
		case strings.Contains(args[4], ".Subnet"):
			return "10.40.0.0/16 ", nil
		}
		return "10.40.0.1 1370", nil
	})
	if _, err := remoteVPCNetwork(context.Background(), dockerEngine{host: host.DockerHost}, "vpc-1", netip.MustParsePrefix("10.40.0.0/16"), host, 1370); err == nil {
		t.Error("a remote network holding the VPC's own gateway was adopted")
	}
}

func TestTheNodesOfAClusterAreListedOnEveryEngineThatAnswers(t *testing.T) {
	p := &provisioner{zones: mustZones(t, remoteZones), pullsConfigured: map[string]bool{}}
	fakeDocker(t, func(args []string) (string, error) {
		if args[0] == "--host" {
			return "i-3 kind-a-i-3", nil
		}
		return "i-1 kind-a-i-1\ni-2 kind-a-i-2", nil
	})
	nodes, unreachable := p.nodeContainers(context.Background(), "kind-a", true)
	if len(unreachable) != 0 || len(nodes) != 3 || nodes["i-1"].engine.remote() || !nodes["i-3"].engine.remote() || nodes["i-3"].name != "kind-a-i-3" {
		t.Fatalf("the nodes are %+v, unreachable %v", nodes, unreachable)
	}

	fakeDocker(t, func(args []string) (string, error) {
		if args[0] == "--host" {
			return "", errors.New("ssh: connect to host 10.78.0.2: Connection timed out")
		}
		return "i-1 kind-a-i-1", nil
	})
	nodes, unreachable = p.nodeContainers(context.Background(), "kind-a", true)
	if len(nodes) != 1 || nodes["i-1"].name != "kind-a-i-1" {
		t.Errorf("with the remote engine down the local nodes are %+v", nodes)
	}
	if _, down := unreachable[dockerEngine{host: "ssh://provisioner@10.78.0.2"}]; !down || len(unreachable) != 1 {
		t.Errorf("unreachable is %v", unreachable)
	}
}

func TestARemoteNodeIsRemovedOnlyWhenItsClusterIsGone(t *testing.T) {
	p := &provisioner{zones: mustZones(t, remoteZones), pullsConfigured: map[string]bool{"eks-us-east-1-gone-i-4": true}, log: slog.New(slog.DiscardHandler)}
	calls := fakeDocker(t, func(args []string) (string, error) {
		if args[0] != "--host" {
			t.Errorf("the sweep ran on the local engine: %v", args)
		}
		if args[2] == "ps" {
			return "eks-us-east-1-live eks-us-east-1-live-i-3\neks-us-east-1-gone eks-us-east-1-gone-i-4\neks-eu-west-1-other eks-eu-west-1-other-i-5", nil
		}
		return "", nil
	})
	if err := p.sweepRemoteNodes(context.Background(), "us-east-1", []string{"eks-us-east-1-live"}); err != nil {
		t.Fatal(err)
	}
	var removed []string
	for _, call := range *calls {
		if slices.Contains(call, "rm") {
			removed = append(removed, call[len(call)-1])
		}
	}
	if !slices.Equal(removed, []string{"eks-us-east-1-gone-i-4"}) {
		t.Errorf("removed %v", removed)
	}
	if p.pullsConfigured["eks-us-east-1-gone-i-4"] {
		t.Error("the removed node is still counted as configured")
	}
}

func TestANodeContainerIsJoinedOnlyWhenTheKubeletHasItsKubeconfig(t *testing.T) {
	node := nodeContainer{name: "kind-a-i-3", engine: dockerEngine{host: "ssh://h"}}
	for name, c := range map[string]struct {
		err     error
		want    bool
		wantErr bool
	}{
		// docker cp reads a stopped container as well, so a stopped node that joined stays.
		"joined, running or stopped": {nil, true, false},
		"join not finished":          {errors.New(`Error response from daemon: Could not find the file /etc/kubernetes/kubelet.conf in container kind-a-i-3`), false, false},
		"engine unreachable":         {errors.New("ssh: connect to host 10.78.0.2: Connection timed out"), false, true},
	} {
		fakeDocker(t, func(args []string) (string, error) {
			if !slices.Contains(args, "cp") {
				t.Errorf("%s: ran %v", name, args)
			}
			return "", c.err
		})
		joined, err := nodeJoined(context.Background(), node)
		if joined != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: joined %v, err %v", name, joined, err)
		}
	}
}

func TestARemoteEngineThatDoesNotAnswerIsLeftAloneForThePass(t *testing.T) {
	p := &provisioner{zones: mustZones(t, remoteZones), log: slog.New(slog.DiscardHandler)}
	fakeDocker(t, func(args []string) (string, error) {
		if args[0] == "--host" {
			return "", errors.New("context deadline exceeded")
		}
		t.Errorf("the local engine was probed: %v", args)
		return "", nil
	})
	down := p.probeEngines(context.Background())
	if _, ok := down[dockerEngine{host: "ssh://provisioner@10.78.0.2"}]; !ok || len(down) != 1 {
		t.Fatalf("down is %v", down)
	}
	p.enginesDown = down
	fakeDocker(t, func(args []string) (string, error) {
		if args[0] == "--host" {
			t.Errorf("an engine that is down was asked again in the same pass: %v", args)
		}
		return "i-1 kind-a-i-1", nil
	})
	nodes, unreachable := p.nodeContainers(context.Background(), "kind-a", true)
	if len(nodes) != 1 || len(unreachable) != 1 {
		t.Errorf("nodes %v, unreachable %v", nodes, unreachable)
	}
	if err := p.sweepRemoteNodes(context.Background(), "us-east-1", nil); err != nil {
		t.Errorf("the sweep failed on an engine it should skip: %v", err)
	}
}

func TestANetworkIsAdoptedEvenWhenTheSubnetsLeaveNoBlockFree(t *testing.T) {
	cidr := netip.MustParsePrefix("10.0.0.0/16")
	covering := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/17"), netip.MustParsePrefix("10.0.128.0/17")}
	fakeDocker(t, func(args []string) (string, error) {
		switch {
		case args[1] == "ls":
			return "kind", nil
		case strings.Contains(args[4], ".Subnet"):
			return "10.0.0.0/16 ", nil
		}
		return "10.0.0.1 <no value>", nil
	})
	if name, err := vpcNetwork(context.Background(), "vpc-1", cidr, covering, 0); err != nil || name != "kind" {
		t.Errorf("got %q, %v", name, err)
	}
}

func TestAVolumeAttachedToANodeOfARemoteZoneIsRefused(t *testing.T) {
	remote := map[string]dockerEngine{"i-3": {host: "ssh://h"}}
	attached := ec2types.Volume{VolumeId: aws.String("vol-1"), Attachments: []ec2types.VolumeAttachment{{InstanceId: aws.String("i-3"), DeleteOnTermination: aws.Bool(false)}}}
	read, err := regionVolume(attached, map[string]string{"i-1": "kind-a-i-1"}, remote)
	if err == nil || !strings.Contains(err.Error(), "vol-1") {
		t.Errorf("got %v", err)
	}
	// Still in the Region's list, so its data is kept, with no node to put a device on.
	if read.ID != "vol-1" || read.Node != "" {
		t.Errorf("the refused volume reads %+v", read)
	}
	root := ec2types.Volume{VolumeId: aws.String("vol-2"), Attachments: []ec2types.VolumeAttachment{{InstanceId: aws.String("i-3"), DeleteOnTermination: aws.Bool(true)}}}
	if err := refuseRemoteAttachment(root, remote); err != nil {
		t.Errorf("the root volume was refused: %v", err)
	}
	local := ec2types.Volume{VolumeId: aws.String("vol-3"), Attachments: []ec2types.VolumeAttachment{{InstanceId: aws.String("i-1"), DeleteOnTermination: aws.Bool(false)}}}
	if err := refuseRemoteAttachment(local, remote); err != nil {
		t.Errorf("a volume on a local node was refused: %v", err)
	}
}

func TestARemoteNetworkIsAdoptedOnlyWithTheZonesBlock(t *testing.T) {
	host := mustZones(t, remoteZones)["us-east-1c"]
	for described, want := range map[string]bool{
		"10.40.0.3 1370 10.40.255.192/27": true,
		"10.40.0.3 1370 10.40.255.160/27": false,
	} {
		fakeDocker(t, func(args []string) (string, error) {
			args = args[2:]
			switch {
			case args[1] == "ls":
				return "vpc", nil
			case strings.Contains(args[4], ".Subnet"):
				return "10.40.0.0/16 ", nil
			}
			return described, nil
		})
		name, err := remoteVPCNetwork(context.Background(), dockerEngine{host: host.DockerHost}, "vpc-1", netip.MustParsePrefix("10.40.0.0/16"), host, 1370)
		if want != (err == nil && name == "vpc") {
			t.Errorf("%s: %q, %v", described, name, err)
		}
	}
}
