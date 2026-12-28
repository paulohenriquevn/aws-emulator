// SPDX-License-Identifier: CC0-1.0

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// vpcResolver is the VPC's DNS server when its node containers run on more than one Docker
// engine, the part of the Amazon-provided resolver a VPC needs here: it answers the name of
// every container on the VPC's network, on whichever engine runs it, and asks the host's
// resolvers everything else.
//
// A node container asks Docker's embedded DNS (kind points it at its network's gateway),
// and that server knows only the containers of its own engine. A node on a zone host is
// started with this resolver as its DNS server, so the embedded DNS there asks it for the
// names its engine does not run, such as the control plane's.
type vpcResolver struct {
	network  string
	engines  []dockerEngine
	upstream []string
	log      *slog.Logger

	// listing lets one query at a time list the containers; the others wait for its list.
	listing sync.Mutex

	mu        sync.Mutex
	records   map[string]netip.Addr
	refreshed time.Time
	conns     []io.Closer
}

// recordsMaxAge is how long the resolver answers from the containers it last listed. A
// name it does not hold makes it list them again at once, so a container that has just
// started resolves on its first query.
const recordsMaxAge = 5 * time.Second

func newVPCResolver(network string, engines []dockerEngine, upstream []string, log *slog.Logger) *vpcResolver {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &vpcResolver{network: network, engines: engines, upstream: upstream, log: log}
}

// hostResolvers is the nameservers of the host's resolv.conf, the servers the emulator's
// own lookups use, each as host:53.
func hostResolvers(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the host's resolvers: %w", err)
	}
	var servers []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, net.JoinHostPort(fields[1], "53"))
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%s names no nameserver, so the VPC resolver has nowhere to ask a name outside the VPC", path)
	}
	return servers, nil
}

// serve answers on address over UDP and TCP and returns the UDP address it listens on (the
// same port on TCP).
func (r *vpcResolver) serve(ctx context.Context, address netip.AddrPort) (string, error) {
	packets, err := net.ListenPacket("udp", address.String())
	if err != nil {
		return "", fmt.Errorf("the VPC resolver listening on %s/udp: %w", address, err)
	}
	bound := packets.LocalAddr().String()
	stream, err := net.Listen("tcp", bound)
	if err != nil {
		packets.Close()
		return "", fmt.Errorf("the VPC resolver listening on %s/tcp: %w", bound, err)
	}
	r.mu.Lock()
	r.conns = append(r.conns, packets, stream)
	r.mu.Unlock()
	go r.servePackets(ctx, packets)
	go r.serveStream(ctx, stream)
	return bound, nil
}

func (r *vpcResolver) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

func (r *vpcResolver) servePackets(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				r.log.Error("the VPC resolver stopped reading", "network", r.network, "error", err)
			}
			return
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			reply, err := r.reply(ctx, query, "udp")
			if err != nil {
				r.log.Warn("the VPC resolver dropped a query it could not parse", "network", r.network, "error", err)
				return
			}
			if _, err := conn.WriteTo(reply, from); err != nil {
				r.log.Warn("the VPC resolver could not send an answer", "network", r.network, "error", err)
			}
		}()
	}
}

func (r *vpcResolver) serveStream(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				r.log.Error("the VPC resolver stopped accepting", "network", r.network, "error", err)
			}
			return
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(conn, query); err != nil {
				return
			}
			reply, err := r.reply(ctx, query, "tcp")
			if err != nil {
				r.log.Warn("the VPC resolver dropped a query it could not parse", "network", r.network, "error", err)
				return
			}
			binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
			_, _ = conn.Write(append(size[:], reply...))
		}()
	}
}

// reply is answer's reply to query or, when it has none, a server failure, which the client
// hears at once instead of waiting out its timeout. Only a query that does not parse gets
// no reply.
func (r *vpcResolver) reply(ctx context.Context, query []byte, network string) ([]byte, error) {
	reply, err := r.answer(ctx, query, network)
	if err == nil {
		return reply, nil
	}
	r.log.Warn("the VPC resolver answers a server failure", "network", r.network, "error", err)
	return serverFailure(query)
}

// serverFailure is the SERVFAIL reply to query, with its id and question.
func serverFailure(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, fmt.Errorf("parsing a query: %w", err)
	}
	question, err := parser.Question()
	if err != nil {
		return nil, fmt.Errorf("parsing a query's question: %w", err)
	}
	reply := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure})
	if err := reply.StartQuestions(); err != nil {
		return nil, err
	}
	if err := reply.Question(question); err != nil {
		return nil, err
	}
	return reply.Finish()
}

// answer is the reply to query: the address of a container of the VPC, or the upstream's
// reply for any other name.
func (r *vpcResolver) answer(ctx context.Context, query []byte, network string) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, fmt.Errorf("parsing a query: %w", err)
	}
	question, err := parser.Question()
	if err != nil {
		return nil, fmt.Errorf("parsing a query's question: %w", err)
	}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	if question.Class == dnsmessage.ClassINET && !strings.Contains(name, ".") {
		addr, found, err := r.lookup(ctx, name)
		if err != nil {
			// The engines did not answer: the name may still be a container, so a server
			// failure rather than a wrong NXDOMAIN, and the client asks again.
			return nil, err
		}
		if found {
			return containerAnswer(header, question, addr)
		}
	}
	return r.forward(ctx, query, network)
}

// containerAnswer is the A record of a container, or an empty answer to any other type of
// a name that exists, which tells the client the name has no record of that type.
func containerAnswer(header dnsmessage.Header, question dnsmessage.Question, addr netip.Addr) ([]byte, error) {
	reply := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true})
	reply.EnableCompression()
	if err := reply.StartQuestions(); err != nil {
		return nil, err
	}
	if err := reply.Question(question); err != nil {
		return nil, err
	}
	if err := reply.StartAnswers(); err != nil {
		return nil, err
	}
	if question.Type == dnsmessage.TypeA {
		// Docker's embedded DNS gives its own records a TTL of 600; a short one here lets a
		// replaced container take over its name sooner.
		if err := reply.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 5}, dnsmessage.AResource{A: addr.As4()}); err != nil {
			return nil, err
		}
	}
	return reply.Finish()
}

// lookup is the address of the container name on the VPC's network, listing the
// containers of every engine again when the last list is old or lacks the name.
func (r *vpcResolver) lookup(ctx context.Context, name string) (netip.Addr, bool, error) {
	r.mu.Lock()
	addr, found := r.records[name]
	fresh := time.Since(r.refreshed) < recordsMaxAge
	r.mu.Unlock()
	if found && fresh {
		return addr, true, nil
	}
	asked := time.Now()
	r.listing.Lock()
	defer r.listing.Unlock()
	r.mu.Lock()
	addr, found = r.records[name]
	listedSince := r.refreshed.After(asked)
	r.mu.Unlock()
	if listedSince {
		return addr, found, nil
	}
	records, err := r.list(ctx)
	if err != nil {
		return netip.Addr{}, false, err
	}
	r.mu.Lock()
	r.records, r.refreshed = records, time.Now()
	r.mu.Unlock()
	addr, found = records[name]
	return addr, found, nil
}

// list is every container on the VPC's network, by name, on every engine. An engine that
// does not answer fails the list, since a name missing from it may be one of its own.
func (r *vpcResolver) list(ctx context.Context) (map[string]netip.Addr, error) {
	records := map[string]netip.Addr{}
	for _, engine := range r.engines {
		out, err := dockerOn(ctx, engine, "network", "inspect", r.network, "--format", "{{range .Containers}}{{.Name}} {{.IPv4Address}};{{end}}")
		if err != nil {
			return nil, fmt.Errorf("listing the containers of network %s on %s: %w", r.network, engine, err)
		}
		for _, entry := range strings.Split(out, ";") {
			name, address, ok := strings.Cut(strings.TrimSpace(entry), " ")
			if !ok {
				continue
			}
			prefix, err := netip.ParsePrefix(address)
			if err != nil {
				return nil, fmt.Errorf("container %s on %s has address %q: %w", name, engine, address, err)
			}
			records[strings.ToLower(name)] = prefix.Addr()
		}
	}
	return records, nil
}

// forward sends query to the host's resolvers in turn and returns the first reply.
func (r *vpcResolver) forward(ctx context.Context, query []byte, network string) ([]byte, error) {
	var errs []error
	for _, server := range r.upstream {
		reply, err := exchange(ctx, network, server, query)
		if err == nil {
			return reply, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", server, err))
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("no upstream resolver for a name outside the VPC")
	}
	return nil, errors.Join(errs...)
}

func exchange(ctx context.Context, network, server string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if network == "tcp" {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(query)))
		if _, err := conn.Write(append(size[:], query...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		reply := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err := io.ReadFull(conn, reply)
		return reply, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	reply := make([]byte, 65535)
	n, err := conn.Read(reply)
	return reply[:n], err
}

// ensureVPCResolver serves the resolver of the VPC whose local network is network at its
// gateway, the address this host holds on the VPC, port 53, and returns that address.
func (p *provisioner) ensureVPCResolver(network string, gateway netip.Addr) (netip.Addr, error) {
	p.resolversMu.Lock()
	defer p.resolversMu.Unlock()
	if _, serving := p.resolvers[network]; serving {
		return gateway, nil
	}
	upstream, err := hostResolvers("/etc/resolv.conf")
	if err != nil {
		return netip.Addr{}, err
	}
	resolver := newVPCResolver(network, p.zones.engines(), upstream, p.log)
	if _, err := resolver.serve(p.serveCtx, netip.AddrPortFrom(gateway, 53)); err != nil {
		return netip.Addr{}, err
	}
	p.resolvers[network] = resolver
	p.log.Info("serving the VPC resolver", "network", network, "address", gateway, "upstream", upstream)
	return gateway, nil
}

func (p *provisioner) closeResolvers() {
	p.resolversMu.Lock()
	defer p.resolversMu.Unlock()
	for network, resolver := range p.resolvers {
		resolver.close()
		delete(p.resolvers, network)
	}
}
