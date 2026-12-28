// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// instanceLabel names, on a node container, the EC2 instance the container is.
const instanceLabel = "aws-emulator.instance-id"

// nodeInstance is an EC2 instance of one of a cluster's managed node groups.
type nodeInstance struct {
	ID           string
	Address      string
	Hostname     string
	Zone         string
	InstanceType string
	Nodegroup    string
}

// nodeRegistration is what the kubelet of an instance registers with: the node name, the
// providerID, the address, and the labels and taints of its node group.
type nodeRegistration struct {
	Instance nodeInstance
	Region   string
	Labels   map[string]string
	Taints   []string
}

// joinConfiguration is the kubeadm JoinConfiguration of an instance.
func joinConfiguration(registration nodeRegistration, apiServer, token, caHash string) string {
	instance := registration.Instance
	labels := map[string]string{
		"eks.amazonaws.com/nodegroup":      instance.Nodegroup,
		"eks.amazonaws.com/capacityType":   "ON_DEMAND",
		"node.kubernetes.io/instance-type": instance.InstanceType,
		"topology.kubernetes.io/region":    registration.Region,
		"topology.kubernetes.io/zone":      instance.Zone,
	}
	for key, value := range registration.Labels {
		labels[key] = value
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, key := range keys {
		pairs = append(pairs, key+"="+labels[key])
	}
	args := fmt.Sprintf(`  - {name: provider-id, value: "aws:///%s/%s"}
  - {name: node-ip, value: %q}
  - {name: node-labels, value: %q}
  - {name: image-credential-provider-config, value: %q}
  - {name: image-credential-provider-bin-dir, value: %q}
`, instance.Zone, instance.ID, instance.Address, strings.Join(pairs, ","), credentialProviderConfigPath, credentialProviderDir)
	if len(registration.Taints) > 0 {
		args += fmt.Sprintf("  - {name: register-with-taints, value: %q}\n", strings.Join(registration.Taints, ","))
	}
	return fmt.Sprintf(`apiVersion: kubeadm.k8s.io/v1beta4
kind: JoinConfiguration
discovery:
  bootstrapToken:
    apiServerEndpoint: %q
    token: %q
    caCertHashes: [%q]
nodeRegistration:
  name: %q
  criSocket: unix:///run/containerd/containerd.sock
  kubeletExtraArgs:
%s`, apiServer, token, caHash, instance.Hostname, args)
}

// nodegroupTaints is a node group's taints in the form kubelet registers them with.
func nodegroupTaints(taints []ekstypes.Taint) []string {
	effects := map[ekstypes.TaintEffect]string{
		ekstypes.TaintEffectNoSchedule:       "NoSchedule",
		ekstypes.TaintEffectNoExecute:        "NoExecute",
		ekstypes.TaintEffectPreferNoSchedule: "PreferNoSchedule",
	}
	var out []string
	for _, taint := range taints {
		entry := aws.ToString(taint.Key)
		if value := aws.ToString(taint.Value); value != "" {
			entry += "=" + value
		}
		out = append(out, entry+":"+effects[taint.Effect])
	}
	return out
}

var joinCommand = regexp.MustCompile(`--token\s+(\S+)\s+--discovery-token-ca-cert-hash\s+(\S+)`)

// reconcileNodes makes the node containers of a cluster match the running instances of
// its node groups: an instance with no container is created and joined, and a container
// whose instance is gone is removed with its Node.
func (p *provisioner) reconcileNodes(ctx context.Context, region, name string) error {
	instances, err := p.nodegroupInstances(ctx, region, name)
	if err != nil {
		return err
	}
	containers, unreachable := p.nodeContainers(ctx, kindName(region, name), true)
	wanted := map[string]bool{}
	var failures []string
	// Logged, not failed: the cluster's other zones and its add-ons go on at their pace,
	// and the zone's node is neither started elsewhere nor removed.
	for _, err := range unreachable {
		p.log.Error("a remote engine is unreachable", "cluster", name, "error", err)
	}
	for _, instance := range instances {
		wanted[instance.ID] = true
		engine := p.zones.engineFor(instance.Zone)
		if _, down := unreachable[engine]; down {
			// Neither started again elsewhere nor joined twice: its node may still be up there.
			continue
		}
		if node, ok := containers[instance.ID]; ok {
			if node.engine != engine {
				// The zone moved to another machine: the instance starts over there.
				if err := p.removeNode(ctx, region, name, node); err != nil {
					failures = append(failures, err.Error())
				}
				continue
			}
			if !p.pullsConfigured[node.name] {
				// Once per run: a container whose join never finished (the engine went away
				// in the middle, or docker run failed after creating it) starts over.
				joined, err := nodeJoined(ctx, node)
				if err != nil {
					failures = append(failures, err.Error())
					continue
				}
				if !joined {
					p.log.Warn("a node container never joined; starting it over", "cluster", name, "instance", instance.ID, "engine", node.engine.String())
					if _, err := dockerOn(ctx, node.engine, "rm", "-f", node.name); err != nil {
						failures = append(failures, err.Error())
					}
					continue
				}
			}
			if err := p.ensureImagePulls(ctx, region, name, node); err != nil {
				failures = append(failures, err.Error())
			}
			continue
		}
		if err := p.joinInstance(ctx, region, name, instance); err != nil {
			failures = append(failures, err.Error())
		}
	}
	for id, node := range containers {
		if wanted[id] {
			continue
		}
		if err := p.removeNode(ctx, region, name, node); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("nodes of %s: %s", name, strings.Join(failures, "; "))
	}
	return nil
}

// nodegroupInstances are the running EC2 instances the cluster's managed node groups
// launched, which Amazon EKS tags with the cluster and the node group.
func (p *provisioner) nodegroupInstances(ctx context.Context, region, name string) ([]nodeInstance, error) {
	paginator := ec2.NewDescribeInstancesPaginator(p.ec2(region), &ec2.DescribeInstancesInput{Filters: []ec2types.Filter{
		{Name: aws.String("tag:eks:cluster-name"), Values: []string{name}},
		{Name: aws.String("instance-state-name"), Values: []string{"running"}},
	}})
	var instances []nodeInstance
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("the instances of %s: %w", name, err)
		}
		for _, reservation := range page.Reservations {
			for _, instance := range reservation.Instances {
				nodegroup := tagValue(instance.Tags, "eks:nodegroup-name")
				if nodegroup == "" || tagValue(instance.Tags, "eks:cluster-name") != name {
					continue
				}
				hostname := aws.ToString(instance.PrivateDnsName)
				if hostname == "" {
					hostname = aws.ToString(instance.InstanceId)
				}
				instances = append(instances, nodeInstance{
					ID:           aws.ToString(instance.InstanceId),
					Address:      aws.ToString(instance.PrivateIpAddress),
					Hostname:     hostname,
					Zone:         aws.ToString(instance.Placement.AvailabilityZone),
					InstanceType: string(instance.InstanceType),
					Nodegroup:    nodegroup,
				})
			}
		}
	}
	return instances, nil
}

// nodeContainer is a node container and the engine it runs on.
type nodeContainer struct {
	name   string
	engine dockerEngine
}

// nodeJoined tells whether kubeadm join finished on a node container, running or stopped:
// it writes the kubelet's kubeconfig last. Only a file Docker reports missing counts as not
// joined; any other failure is an error, so a stopped node that did join keeps its data.
func nodeJoined(ctx context.Context, node nodeContainer) (bool, error) {
	_, err := dockerOn(ctx, node.engine, "cp", node.name+":/etc/kubernetes/kubelet.conf", "-")
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), "Could not find the file") {
		return false, nil
	}
	return false, err
}

// nodeContainers lists the node containers of a kind cluster on every engine, by the
// instance they are. all includes the stopped ones. An engine that cannot be listed is in
// unreachable, and the others are still listed.
func (p *provisioner) nodeContainers(ctx context.Context, kind string, all bool) (map[string]nodeContainer, map[dockerEngine]error) {
	containers := map[string]nodeContainer{}
	unreachable := map[dockerEngine]error{}
	for _, engine := range p.zones.engines() {
		if err, down := p.enginesDown[engine]; down {
			unreachable[engine] = err
			continue
		}
		args := []string{"ps"}
		if all {
			args = append(args, "-a")
		}
		args = append(args, "--filter", "label=io.x-k8s.kind.cluster="+kind, "--filter", "label="+instanceLabel,
			"--format", `{{.Label "`+instanceLabel+`"}} {{.Names}}`)
		listed, err := dockerOn(ctx, engine, args...)
		if err != nil {
			unreachable[engine] = fmt.Errorf("listing the nodes of %s on %s: %w", kind, engine, err)
			continue
		}
		for _, line := range strings.Split(listed, "\n") {
			if id, container, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
				containers[id] = nodeContainer{name: container, engine: engine}
			}
		}
	}
	return containers, unreachable
}

// joinInstance runs a kind node container as the instance, at the instance's address on
// the VPC's network, on the engine of the instance's zone, and joins it to the cluster with
// a bootstrap token.
func (p *provisioner) joinInstance(ctx context.Context, region, name string, instance nodeInstance) error {
	kind := kindName(region, name)
	controlPlane := kind + "-control-plane"
	image, err := docker(ctx, "inspect", "-f", "{{.Config.Image}}", controlPlane)
	if err != nil {
		return err
	}
	networks, err := docker(ctx, "inspect", "-f", "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}", controlPlane)
	if err != nil {
		return err
	}
	fields := strings.Fields(networks)
	if len(fields) == 0 {
		return fmt.Errorf("control plane %s is on no network", controlPlane)
	}
	engine := p.zones.engineFor(instance.Zone)
	network, dns, err := p.nodeNetwork(ctx, region, name, engine, instance.Zone, fields[0])
	if err != nil {
		return err
	}
	nodegroup, err := p.eks(region).DescribeNodegroup(ctx, &eks.DescribeNodegroupInput{ClusterName: aws.String(name), NodegroupName: aws.String(instance.Nodegroup)})
	if err != nil {
		return fmt.Errorf("describing node group %s: %w", instance.Nodegroup, err)
	}
	node := nodeContainer{name: kind + "-" + instance.ID, engine: engine}
	p.log.Info("joining an instance", "cluster", name, "instance", instance.ID, "address", instance.Address, "nodegroup", instance.Nodegroup, "zone", instance.Zone, "engine", engine.String())
	_, err = dockerOn(ctx, engine, nodeRunArgs(node, instance, network, dns, kind, image)...)
	if err != nil {
		return err
	}
	if err := p.join(ctx, region, name, node, controlPlane, nodeRegistration{
		Instance: instance,
		Region:   region,
		Labels:   nodegroup.Nodegroup.Labels,
		Taints:   nodegroupTaints(nodegroup.Nodegroup.Taints),
	}); err != nil {
		// Removed so the next pass starts the instance over instead of finding a container
		// that never joined.
		if _, removeErr := dockerOn(context.WithoutCancel(ctx), engine, "rm", "-f", node.name); removeErr != nil {
			return fmt.Errorf("%w; removing %s: %v", err, node.name, removeErr)
		}
		return err
	}
	return nil
}

// nodeNetwork is the network a node container of zone joins on engine: the control plane's
// own on the local engine, and on a remote one the same VPC's network, made there with the
// zone's gateway and block and the local network's MTU. For a remote engine it also gives
// the address of the VPC resolver the node asks for names its engine does not run.
func (p *provisioner) nodeNetwork(ctx context.Context, region, name string, engine dockerEngine, zone, local string) (string, netip.Addr, error) {
	if !engine.remote() {
		return local, netip.Addr{}, nil
	}
	described, err := p.eks(region).DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(name)})
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("describing cluster %s: %w", name, err)
	}
	vpcID := ""
	if config := described.Cluster.ResourcesVpcConfig; config != nil {
		vpcID = aws.ToString(config.VpcId)
	}
	if vpcID == "" {
		return "", netip.Addr{}, fmt.Errorf("cluster %s has no VPC, so zone %s cannot get its network on %s", name, zone, engine)
	}
	cidr, subnets, err := p.vpcLayout(ctx, region, vpcID)
	if err != nil {
		return "", netip.Addr{}, err
	}
	// The block the local network really hands out from, which a subnet added later does
	// not move.
	ranges, err := docker(ctx, "network", "inspect", local, "--format", "{{range .IPAM.Config}}{{.IPRange}} {{end}}")
	if err != nil {
		return "", netip.Addr{}, err
	}
	localRange, err := netip.ParsePrefix(strings.TrimSpace(ranges))
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("network %s hands out addresses from %q, not one block, so no block is free for zone %s: %w", local, strings.TrimSpace(ranges), zone, err)
	}
	host := p.zones[zone]
	if err := host.checkFits(zone, cidr, localRange, subnets); err != nil {
		return "", netip.Addr{}, err
	}
	mtu, err := networkMTU(ctx, local)
	if err != nil {
		return "", netip.Addr{}, err
	}
	if mtu != p.vpcNetworkMTU {
		return "", netip.Addr{}, fmt.Errorf("network %s has MTU %d, not --vpc-network-mtu %d: a node of zone %s on %s would lose the packets the tunnel cannot carry; the network gets the MTU when the VPC's clusters are created again", local, mtu, p.vpcNetworkMTU, zone, engine)
	}
	network, err := remoteVPCNetwork(ctx, engine, vpcID, cidr, host, mtu)
	if err != nil {
		return "", netip.Addr{}, err
	}
	dns, err := p.ensureVPCResolver(local, gatewayOf(cidr))
	if err != nil {
		return "", netip.Addr{}, err
	}
	return network, dns, nil
}

func (p *provisioner) join(ctx context.Context, region, name string, node nodeContainer, controlPlane string, registration nodeRegistration) error {
	if err := waitFor(ctx, 90*time.Second, node.name+" starting containerd", func() error {
		state, err := dockerOn(ctx, node.engine, "exec", node.name, "systemctl", "is-active", "containerd")
		if err != nil || state != "active" {
			return fmt.Errorf("containerd is %q", state)
		}
		return nil
	}); err != nil {
		return err
	}
	printed, err := docker(ctx, "exec", controlPlane, "kubeadm", "token", "create", "--ttl", "15m", "--print-join-command")
	if err != nil {
		return err
	}
	match := joinCommand.FindStringSubmatch(printed)
	if match == nil {
		return fmt.Errorf("kubeadm printed no token and CA hash: %q", printed)
	}
	endpoint, err := p.controlPlaneInterface(ctx, region, name, nil)
	if err != nil {
		return err
	}
	// The kubelet starts with the image credential provider, so its files are there first.
	pulls, err := p.nodePulls(ctx, region, name)
	if err != nil {
		return err
	}
	if err := configureImagePulls(ctx, node, pulls); err != nil {
		return err
	}
	config := joinConfiguration(registration, fmt.Sprintf("%s:%d", endpoint, apiServerPort), match[1], match[2])
	if err := dockerOnWithInput(ctx, node.engine, config, "exec", "-i", node.name, "sh", "-c", "cat > /kind/join.yaml"); err != nil {
		return err
	}
	if _, err := dockerOn(ctx, node.engine, "exec", node.name, "kubeadm", "join", "--config", "/kind/join.yaml", "--skip-phases=preflight"); err != nil {
		return fmt.Errorf("kubeadm join of %s: %w", registration.Instance.ID, err)
	}
	p.pullsConfigured[node.name] = true
	return nil
}

func (p *provisioner) removeNode(ctx context.Context, region, name string, node nodeContainer) error {
	hostname, err := dockerOn(ctx, node.engine, "inspect", "-f", "{{.Config.Hostname}}", node.name)
	if err != nil {
		return err
	}
	clientset, err := p.clientset(region, name)
	if err != nil {
		return err
	}
	if err := clientset.CoreV1().Nodes().Delete(ctx, hostname, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("deleting node %s: %w", hostname, err)
	}
	p.log.Info("removed a node whose instance is gone", "cluster", name, "node", hostname, "engine", node.engine.String())
	delete(p.pullsConfigured, node.name)
	_, err = dockerOn(ctx, node.engine, "rm", "-f", node.name)
	return err
}

// sweepRemoteNodes removes, on every remote engine, the node containers of this Region whose
// kind cluster no longer exists here. kind delete sees only the local engine, so this is
// what removes a deleted cluster's remote nodes; it runs every pass, so an engine that was
// down when the cluster went is swept when it is back.
func (p *provisioner) sweepRemoteNodes(ctx context.Context, region string, clusters []string) error {
	live := map[string]bool{}
	for _, kind := range clusters {
		live[kind] = true
	}
	prefix := kindName(region, "")
	var failures []string
	for _, engine := range p.zones.engines() {
		if !engine.remote() {
			continue
		}
		if _, down := p.enginesDown[engine]; down {
			continue
		}
		listed, err := dockerOn(ctx, engine, "ps", "-a", "--filter", "label="+instanceLabel,
			"--format", `{{.Label "io.x-k8s.kind.cluster"}} {{.Names}}`)
		if err != nil {
			failures = append(failures, fmt.Sprintf("listing the nodes on %s: %v", engine, err))
			continue
		}
		for _, line := range strings.Split(listed, "\n") {
			kind, container, ok := strings.Cut(strings.TrimSpace(line), " ")
			if !ok || !strings.HasPrefix(kind, prefix) || live[kind] {
				continue
			}
			p.log.Info("removing a remote node of a cluster that is gone", "kind", kind, "container", container, "engine", engine.String())
			delete(p.pullsConfigured, container)
			if _, err := dockerOn(ctx, engine, "rm", "-f", container); err != nil {
				failures = append(failures, err.Error())
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("remote nodes of %s: %s", region, strings.Join(failures, "; "))
	}
	return nil
}

func tagValue(tags []ec2types.Tag, key string) string {
	for _, tag := range tags {
		if aws.ToString(tag.Key) == key {
			return aws.ToString(tag.Value)
		}
	}
	return ""
}

// nodeRunArgs is the docker run of a node container. dns is the VPC resolver a node on a
// zone host asks, and the zero address for a node here, whose engine already runs every
// container of the VPC that is not on a zone host.
func nodeRunArgs(node nodeContainer, instance nodeInstance, network string, dns netip.Addr, kind, image string) []string {
	args := []string{"run", "-d", "--name", node.name, "--hostname", instance.Hostname,
		"--privileged", "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
		"--tmpfs", "/tmp", "--tmpfs", "/run", "--volume", "/var", "--volume", "/lib/modules:/lib/modules:ro",
		"--cgroupns=private", "--restart=on-failure:1", "--init=false",
		"--network", network, "--ip", instance.Address}
	if dns.IsValid() {
		args = append(args, "--dns", dns.String())
	}
	return append(args,
		"--label", "io.x-k8s.kind.cluster="+kind, "--label", "io.x-k8s.kind.role=worker", "--label", instanceLabel+"="+instance.ID,
		"--tty", image)
}
