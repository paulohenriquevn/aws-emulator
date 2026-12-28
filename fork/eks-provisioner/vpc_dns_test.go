// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// vpcNetworkContainers answers `docker network inspect` the way each engine does: an engine
// lists only the containers it runs.
func vpcNetworkContainers(args []string) (string, error) {
	if args[0] == "--host" {
		return "eks-us-east-1-a-i-3 10.40.160.4/16;", nil
	}
	return "eks-us-east-1-a-control-plane 10.40.255.224/16;eks-us-east-1-a-i-1 10.40.128.7/16;", nil
}

// lookupThrough resolves name with a client that asks only the server at address, as the
// embedded DNS of a zone host's container does for a name it does not know.
func lookupThrough(t *testing.T, address, name string) ([]string, error) {
	t.Helper()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return resolver.LookupHost(ctx, name)
}

// fakeEngines answers the Docker CLI like vpcNetworkContainers and, unlike fakeDocker, can
// be called from the resolver's goroutines at once.
func fakeEngines(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	previous := runDocker
	runDocker = func(_ context.Context, _ string, _ bool, args []string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return vpcNetworkContainers(args)
	}
	t.Cleanup(func() { runDocker = previous })
}

func startResolver(t *testing.T, upstream []string) string {
	t.Helper()
	zones := mustZones(t, remoteZones)
	resolver := newVPCResolver("aws-emulator-vpc-1-10.40.0.0-16", zones.engines(), upstream, nil)
	address, err := resolver.serve(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.close)
	return address
}

func TestANodeOnAZoneHostResolvesAContainerOfThisHost(t *testing.T) {
	fakeEngines(t)
	address := startResolver(t, nil)
	// The absolute name, as a node asks it: kind's resolv.conf has "search ." and ndots:0.
	got, err := lookupThrough(t, address, "eks-us-east-1-a-control-plane.")
	if err != nil {
		t.Fatalf("the control plane does not resolve through the VPC resolver: %v", err)
	}
	if !slices.Equal(got, []string{"10.40.255.224"}) {
		t.Errorf("the control plane resolves to %v, not 10.40.255.224", got)
	}
}

func TestAContainerOfAZoneHostResolvesFromThisHost(t *testing.T) {
	fakeEngines(t)
	address := startResolver(t, nil)
	got, err := lookupThrough(t, address, "eks-us-east-1-a-i-3.")
	if err != nil || !slices.Equal(got, []string{"10.40.160.4"}) {
		t.Errorf("the zone host's node resolves to %v, %v, not 10.40.160.4", got, err)
	}
}

func TestANameOutsideTheVpcIsAskedOfTheHostsResolver(t *testing.T) {
	upstream := fakeUpstream(t, "github.com.", netip.MustParseAddr("140.82.112.3"))
	fakeEngines(t)
	address := startResolver(t, []string{upstream})
	got, err := lookupThrough(t, address, "github.com.")
	if err != nil || !slices.Equal(got, []string{"140.82.112.3"}) {
		t.Errorf("github.com resolves to %v, %v through the VPC resolver, not the upstream's answer", got, err)
	}
}

func TestAQueryTheResolverCannotAnswerGetsServerFailureAtOnce(t *testing.T) {
	fakeEngines(t)
	// No upstream answers: the client must hear so at once, not wait out its timeout.
	address := startResolver(t, nil)
	query := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = query.StartQuestions()
	_ = query.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	packet, err := query.Finish()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 512)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatalf("no reply within 2 seconds: %v", err)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(reply[:n])
	if err != nil {
		t.Fatal(err)
	}
	if header.ID != 7 || header.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("the reply is id %d rcode %v, not id 7 SERVFAIL", header.ID, header.RCode)
	}
}

func TestAZoneHostsNodeIsStartedWithTheVpcResolver(t *testing.T) {
	remote := nodeRunArgs(nodeContainer{name: "n", engine: dockerEngine{host: "ssh://provisioner@10.78.0.2"}}, nodeInstance{ID: "i-3", Hostname: "ip-10-40-160-4.ec2.internal", Address: "10.40.160.4"},
		"vpc-net", netip.MustParseAddr("10.40.0.1"), "kind-a", "image")
	if !strings.Contains(strings.Join(remote, " "), "--dns 10.40.0.1") {
		t.Errorf("a zone host's node does not ask the VPC resolver: %v", remote)
	}
	local := nodeRunArgs(nodeContainer{name: "n"}, nodeInstance{ID: "i-1", Hostname: "ip-10-40-128-7.ec2.internal", Address: "10.40.128.7"},
		"vpc-net", netip.Addr{}, "kind-a", "image")
	if slices.Contains(local, "--dns") {
		t.Errorf("a node on this host is given a DNS server, though Docker's own already knows the VPC: %v", local)
	}
}

// fakeUpstream is a DNS server that answers one A record and refuses everything else.
func fakeUpstream(t *testing.T, name string, addr netip.Addr) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			question, err := parser.Question()
			if err != nil {
				continue
			}
			reply := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
			reply.EnableCompression()
			_ = reply.StartQuestions()
			_ = reply.Question(question)
			_ = reply.StartAnswers()
			if question.Name.String() == name && question.Type == dnsmessage.TypeA {
				_ = reply.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: addr.As4()})
			}
			out, _ := reply.Finish()
			_, _ = conn.WriteTo(out, from)
		}
	}()
	return conn.LocalAddr().String()
}
