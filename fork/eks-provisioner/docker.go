// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// runDocker runs the Docker CLI with args, as kind itself does, with input on its standard
// input when withInput is set. Tests replace it to see the commands.
var runDocker = func(ctx context.Context, input string, withInput bool, args []string) (string, error) {
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, "docker", args...)
	if withInput {
		command.Stdin = strings.NewReader(input)
	}
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// docker runs the Docker CLI on the local engine.
func docker(ctx context.Context, args ...string) (string, error) {
	return dockerOn(ctx, dockerEngine{}, args...)
}

// remoteCommandTimeout bounds a command on a remote engine, so a tunnel that drops packets
// without closing the connection cannot hold the reconcile loop. kubeadm join, the longest,
// takes under two minutes.
const remoteCommandTimeout = 5 * time.Minute

// dockerOn runs the Docker CLI on engine.
func dockerOn(ctx context.Context, engine dockerEngine, args ...string) (string, error) {
	ctx, cancel := engine.deadline(ctx)
	defer cancel()
	return runDocker(ctx, "", false, engine.command(args))
}

func (e dockerEngine) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if !e.remote() {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, remoteCommandTimeout)
}

// dockerWithInput runs the Docker CLI on the local engine with input on its standard input.
func dockerWithInput(ctx context.Context, input string, args ...string) error {
	return dockerOnWithInput(ctx, dockerEngine{}, input, args...)
}

func dockerOnWithInput(ctx context.Context, engine dockerEngine, input string, args ...string) error {
	ctx, cancel := engine.deadline(ctx)
	defer cancel()
	_, err := runDocker(ctx, input, true, engine.command(args))
	return err
}

// mtuOption is the Docker bridge driver option that sets the MTU of a network's bridge and
// of every container interface on it.
const mtuOption = "com.docker.network.driver.mtu"

// vpcNetwork makes sure a Docker bridge network stands for the VPC on the local engine and
// returns its name.
//
// A network that already has exactly the VPC's CIDR is that VPC's network whatever its
// name, so a network created before the provisioner ran (fork/kubernetes/run.sh creates
// one for the emulator) is adopted rather than fought over. mtu, when it is not zero, is
// the MTU the network is created with, and an adopted network with another MTU is refused:
// nodes on a bridge that reaches another host through a tunnel lose every packet larger
// than the tunnel carries.
func vpcNetwork(ctx context.Context, vpcID string, cidr netip.Prefix, subnets []netip.Prefix, mtu int) (string, error) {
	// Only a network the provisioner creates needs the block: an adopted one keeps its own,
	// even under subnets that cover the whole CIDR (fork/kubernetes/run.sh makes one so).
	ipRange := func() (netip.Prefix, error) {
		block, err := dockerAddressRange(cidr, subnets)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("VPC %s: %w", vpcID, err)
		}
		return block, nil
	}
	return ensureVPCNetwork(ctx, dockerEngine{}, vpcID, cidr, gatewayOf(cidr), ipRange, mtu)
}

// remoteVPCNetwork makes sure the VPC's network stands on the engine of a remote zone, with
// the zone's own gateway and block, and the MTU of the local one.
func remoteVPCNetwork(ctx context.Context, engine dockerEngine, vpcID string, cidr netip.Prefix, host zoneHost, mtu int) (string, error) {
	return ensureVPCNetwork(ctx, engine, vpcID, cidr, host.Gateway, func() (netip.Prefix, error) { return host.IPRange, nil }, mtu)
}

func ensureVPCNetwork(ctx context.Context, engine dockerEngine, vpcID string, cidr netip.Prefix, gateway netip.Addr, ipRange func() (netip.Prefix, error), mtu int) (string, error) {
	names, err := dockerOn(ctx, engine, "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return "", err
	}
	for _, name := range strings.Fields(names) {
		subnet, err := dockerOn(ctx, engine, "network", "inspect", name, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}")
		if err != nil {
			continue
		}
		if !slices.Contains(strings.Fields(subnet), cidr.Masked().String()) {
			continue
		}
		described, err := dockerOn(ctx, engine, "network", "inspect", name, "--format",
			`{{range .IPAM.Config}}{{.Gateway}}{{end}} {{index .Options "`+mtuOption+`"}} {{range .IPAM.Config}}{{.IPRange}}{{end}}`)
		if err != nil {
			return "", err
		}
		fields := strings.Fields(described)
		for len(fields) < 3 {
			fields = append(fields, "")
		}
		gotGateway, gotMTU, gotRange := fields[0], fields[1], fields[2]
		if engine.remote() {
			want, err := ipRange()
			if err != nil {
				return "", err
			}
			if gotRange != want.String() {
				return "", fmt.Errorf("network %s on %s hands out %q for VPC %s, not the zone's ip_range %s; remove it, the provisioner makes it again", name, engine, gotRange, vpcID, want)
			}
		}
		// A local network keeps the gateway it was adopted with, as before; a remote one must
		// hold the zone's, or its containers route to the internet through the wrong host.
		if engine.remote() && gotGateway != gateway.String() {
			return "", fmt.Errorf("network %s on %s has gateway %q for VPC %s, not %s", name, engine, gotGateway, vpcID, gateway)
		}
		if mtu != 0 && strings.TrimSpace(gotMTU) != strconv.Itoa(mtu) {
			return "", fmt.Errorf("network %s on %s has MTU %q for VPC %s, not %d: Docker cannot change the MTU of a network, so it must be created again with it (the provisioner creates it with the VPC's first cluster; a network made beforehand must carry the option)", name, engine, strings.TrimSpace(gotMTU), vpcID, mtu)
		}
		return name, nil
	}
	block, err := ipRange()
	if err != nil {
		return "", err
	}
	name := vpcNetworkName(vpcID, cidr)
	args := []string{"network", "create", name, "--driver", "bridge",
		"--subnet", cidr.Masked().String(), "--ip-range", block.String(), "--gateway", gateway.String(),
		"--label", "aws-emulator.vpc-id=" + vpcID,
		"-o", "com.docker.network.bridge.enable_ip_masquerade=true"}
	if mtu != 0 {
		args = append(args, "-o", mtuOption+"="+strconv.Itoa(mtu))
	}
	if _, err := dockerOn(ctx, engine, args...); err != nil {
		return "", err
	}
	return name, nil
}

// networkMTU is the MTU option a network on the local engine was created with, 0 for
// Docker's default.
func networkMTU(ctx context.Context, name string) (int, error) {
	value, err := docker(ctx, "network", "inspect", name, "--format", `{{index .Options "`+mtuOption+`"}}`)
	if err != nil {
		return 0, err
	}
	value = strings.TrimSpace(value)
	if value == "" || value == "<no value>" {
		return 0, nil
	}
	mtu, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("network %s has MTU option %q: %w", name, value, err)
	}
	return mtu, nil
}

// vpcNetworkName is the Docker network created for a VPC. The CIDR is in the name because
// two emulators on one host hand out the same VPC ids, and Docker keeps the CIDR unique.
func vpcNetworkName(vpcID string, cidr netip.Prefix) string {
	return "aws-emulator-" + vpcID + "-" + strings.ReplaceAll(cidr.Masked().String(), "/", "-")
}

// waitFor runs probe until it succeeds or timeout passes.
func waitFor(ctx context.Context, timeout time.Duration, what string, probe func() error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := probe()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not happen within %s: %w", what, timeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
