// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// dockerEngine is the Docker engine a node container runs on. The zero value is the local
// engine, the one the emulator, the control planes and the kind CLI use.
type dockerEngine struct {
	// host is a DOCKER_HOST value (ssh://user@host, tcp://host:port), passed as --host.
	host string
}

func (e dockerEngine) remote() bool { return e.host != "" }

func (e dockerEngine) String() string {
	if e.host == "" {
		return "the local Docker engine"
	}
	return "the Docker engine at " + e.host
}

// command is the Docker CLI arguments that run args on this engine.
func (e dockerEngine) command(args []string) []string {
	if e.host == "" {
		return args
	}
	return append([]string{"--host", e.host}, args...)
}

// zoneHost is another machine that runs the node containers of one Availability Zone. Its
// VPC bridge is joined to the local one at layer 2 by the host's own network setup (a
// VXLAN over a tunnel), so the instances keep their EC2 addresses and still reach the
// emulator and the control planes at the VPC's gateway, which stays on this host.
type zoneHost struct {
	// DockerHost is the engine the zone's node containers run on.
	DockerHost string `json:"docker_host"`
	// Gateway is the address the remote bridge holds on the VPC's network, and the default
	// route of its containers to the internet. It must differ from the VPC's gateway,
	// which this host holds, and must be an address EC2 never hands out.
	Gateway netip.Addr `json:"gateway"`
	// IPRange is the block the remote engine assigns addresses from to a container that
	// names none. It must not overlap the local engine's block or any subnet.
	IPRange netip.Prefix `json:"ip_range"`
}

// zoneHosts maps an Availability Zone to the machine that runs its node containers. A zone
// that is not in the map runs on the local engine.
type zoneHosts map[string]zoneHost

// loadZoneHosts reads the --zone-docker-hosts file. An empty path is no remote zone.
func loadZoneHosts(path string) (zoneHosts, error) {
	if path == "" {
		return zoneHosts{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the zone Docker hosts: %w", err)
	}
	return parseZoneHosts(raw)
}

func parseZoneHosts(raw []byte) (zoneHosts, error) {
	var file struct {
		Zones zoneHosts `json:"zones"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("the zone Docker hosts: %w", err)
	}
	if file.Zones == nil {
		return nil, fmt.Errorf("the zone Docker hosts have no zones object")
	}
	hosts := map[string]string{}
	for zone, host := range file.Zones {
		if zone == "" {
			return nil, fmt.Errorf("the zone Docker hosts name an empty zone")
		}
		scheme, rest, ok := strings.Cut(host.DockerHost, "://")
		if !ok || rest == "" || !slices.Contains([]string{"ssh", "tcp"}, scheme) {
			return nil, fmt.Errorf("zone %s: docker_host %q is not an ssh:// or tcp:// engine address", zone, host.DockerHost)
		}
		if other, taken := hosts[host.DockerHost]; taken {
			return nil, fmt.Errorf("zones %s and %s name the same docker_host %s; one machine is one zone", other, zone, host.DockerHost)
		}
		hosts[host.DockerHost] = zone
		if !host.Gateway.IsValid() || !host.Gateway.Is4() {
			return nil, fmt.Errorf("zone %s: gateway %q is not an IPv4 address", zone, host.Gateway)
		}
		if !host.IPRange.IsValid() || !host.IPRange.Addr().Is4() || host.IPRange.Masked() != host.IPRange {
			return nil, fmt.Errorf("zone %s: ip_range %q is not an IPv4 block", zone, host.IPRange)
		}
	}
	for zone, host := range file.Zones {
		for other, peer := range file.Zones {
			if zone < other && host.IPRange.Overlaps(peer.IPRange) {
				return nil, fmt.Errorf("zones %s and %s have overlapping ip_range blocks", zone, other)
			}
			if zone != other && host.Gateway == peer.Gateway {
				return nil, fmt.Errorf("zones %s and %s have the same gateway %s", zone, other, host.Gateway)
			}
			if peer.IPRange.Contains(host.Gateway) {
				return nil, fmt.Errorf("zone %s's gateway %s is inside the ip_range of zone %s, which its engine hands out", zone, host.Gateway, other)
			}
		}
	}
	return file.Zones, nil
}

// engineFor is the engine that runs the node containers of zone.
func (z zoneHosts) engineFor(zone string) dockerEngine {
	if host, ok := z[zone]; ok {
		return dockerEngine{host: host.DockerHost}
	}
	return dockerEngine{}
}

// engines is the local engine and then every remote one, in a stable order.
func (z zoneHosts) engines() []dockerEngine {
	engines := []dockerEngine{{}}
	zones := make([]string, 0, len(z))
	for zone := range z {
		zones = append(zones, zone)
	}
	slices.Sort(zones)
	for _, zone := range zones {
		engines = append(engines, dockerEngine{host: z[zone].DockerHost})
	}
	return engines
}

// checkFits refuses a remote zone whose addresses do not fit the VPC: the gateway and the
// block must be inside its CIDR, the gateway must not be the VPC's own (this host holds
// it), and neither may land where EC2 or the local engine hands out addresses.
func (h zoneHost) checkFits(zone string, cidr netip.Prefix, localRange netip.Prefix, subnets []netip.Prefix) error {
	if !cidr.Contains(h.Gateway) {
		return fmt.Errorf("zone %s: gateway %s is outside VPC CIDR %s", zone, h.Gateway, cidr)
	}
	if h.Gateway == gatewayOf(cidr) {
		return fmt.Errorf("zone %s: gateway %s is the VPC's own gateway, which this host holds", zone, h.Gateway)
	}
	if h.Gateway == cidr.Masked().Addr() {
		return fmt.Errorf("zone %s: gateway %s is the VPC's network address", zone, h.Gateway)
	}
	if localRange.Contains(h.Gateway) || h.IPRange.Contains(h.Gateway) {
		return fmt.Errorf("zone %s: gateway %s is inside a block Docker hands out to containers", zone, h.Gateway)
	}
	if !cidr.Contains(h.IPRange.Addr()) || h.IPRange.Bits() < cidr.Bits() {
		return fmt.Errorf("zone %s: ip_range %s is outside VPC CIDR %s", zone, h.IPRange, cidr)
	}
	if h.IPRange.Overlaps(localRange) {
		return fmt.Errorf("zone %s: ip_range %s overlaps the local engine's block %s", zone, h.IPRange, localRange)
	}
	if overlapsAny(h.IPRange, subnets) {
		return fmt.Errorf("zone %s: ip_range %s overlaps a subnet of the VPC", zone, h.IPRange)
	}
	for _, subnet := range subnets {
		if subnet.Contains(h.Gateway) && !reservedBySubnet(subnet, h.Gateway) {
			return fmt.Errorf("zone %s: gateway %s is an address EC2 can give an instance of subnet %s; use one of the subnet's reserved addresses or one outside every subnet", zone, h.Gateway, subnet)
		}
	}
	return nil
}

// reservedBySubnet tells whether EC2 keeps addr out of subnet's pool: the first four
// addresses and the last one of every subnet.
func reservedBySubnet(subnet netip.Prefix, addr netip.Addr) bool {
	base := addrToUint(subnet.Masked().Addr())
	offset := addrToUint(addr) - base
	size := uint32(1) << (32 - subnet.Bits())
	return offset < 4 || offset == size-1
}
