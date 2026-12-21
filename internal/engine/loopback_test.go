package engine_test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

const testPeerAPIPort = 52525

type loopbackNode struct {
	*engine.Session
	peer    peer.Config
	packets chan []byte
}

func newNode(t *testing.T, ipv4, ipv6 string, hybrid bool) *loopbackNode {
	t.Helper()
	nodeKey, discoKey := key.NewNode(), key.NewDisco()
	addresses := []netip.Prefix{netip.MustParsePrefix(ipv4), netip.MustParsePrefix(ipv6)}
	n := &loopbackNode{
		peer: peer.Config{
			Key: nodeKey.Public(), DiscoKey: discoKey.Public(),
			Addresses: addresses, AllowedIPs: addresses, Hybrid: hybrid, AdvertiseDiscoKey: true,
		},
		packets: make(chan []byte, 8),
	}
	environment := transport.Environment{
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
	}
	environment.ListenPacket = func(_ context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
		ip := net.IPv4(127, 0, 0, 1)
		if network == "udp6" {
			ip = net.IPv6loopback
		}
		socket, err := net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: int(address.Port())})
		if err != nil {
			return nil, err
		}
		if network == "udp4" {
			n.peer.Endpoints = []netip.AddrPort{socket.LocalAddr().(*net.UDPAddr).AddrPort()}
		}
		return socket, nil
	}
	var err error
	n.Session, err = engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     environment,
			Context:         t.Context(),
			PrivateKey:      nodeKey,
			DiscoKey:        discoKey,
			OnNetworkChange: func(transport.NetworkInfo) {},
		},
		WriteInbound: func(batch []*buf.Buffer) error {
			for _, packet := range batch {
				n.packets <- bytes.Clone(packet.Bytes())
				packet.Release()
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	n.SetPeerAPIPort(testPeerAPIPort)
	if err := n.Resume(); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *loopbackNode) connect(t *testing.T, remote *loopbackNode, rules []policy.Rule) {
	t.Helper()
	filter, err := policy.New(rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = n.Update(engine.Config{
		Addresses: n.peer.Addresses,
		Policy:    filter,
		Transport: transport.Config{Peers: []peer.Config{remote.peer}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectTunnel(t *testing.T) {
	t.Parallel()
	for name, hybrid := range map[string]bool{"standard": false, "hybrid": true} {
		t.Run(name, func(t *testing.T) {
			client := newNode(t, "100.64.0.1/32", "fd7a:115c:a1e0::1/128", hybrid)
			server := newNode(t, "100.64.0.2/32", "fd7a:115c:a1e0::2/128", hybrid)
			server.connect(t, client, []policy.Rule{{
				SrcIPs:   []string{"*"},
				DstPorts: []policy.NetPortRange{{IP: "*", Ports: policy.PortRange{First: 443, Last: 443}}},
				IPProto:  []int{17},
			}})
			client.connect(t, server, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			path, err := client.Ping(ctx, server.peer.Key)
			if err != nil || path.Endpoint != server.peer.Endpoints[0] {
				t.Fatalf("discover %v: %+v, %v", server.peer.Endpoints[0], path, err)
			}
			for i, prefix := range server.peer.Addresses {
				local, remote := client.peer.Addresses[i].Addr(), prefix.Addr()
				pong, err := client.PingTunnel(ctx, remote, tunnel.PingTSMP)
				if err != nil || pong.PeerAPIPort != testPeerAPIPort {
					t.Fatalf("TSMP ping %v: %+v, %v", remote, pong, err)
				}
				blocked := udpPacket(local, remote, 51000, 80)
				request := udpPacket(local, remote, 51000, 443)
				client.send(blocked, request)
				server.expect(t, ctx, request)
				reply := udpPacket(remote, local, 443, 51000)
				server.send(reply)
				client.expect(t, ctx, reply)
			}
		})
	}
}

func (n *loopbackNode) send(packets ...[]byte) {
	batch := make([]*buf.Buffer, len(packets))
	for i, packet := range packets {
		batch[i] = buf.NewSize(transport.PacketFrontHeadroom + len(packet) + transport.PacketRearHeadroom)
		batch[i].Resize(transport.PacketFrontHeadroom, 0)
		batch[i].Write(packet)
	}
	n.WriteBuffers(batch)
}

func (n *loopbackNode) expect(t *testing.T, ctx context.Context, expected []byte) {
	t.Helper()
	select {
	case packet := <-n.packets:
		if !bytes.Equal(packet, expected) {
			t.Fatalf("received %x, want %x", packet, expected)
		}
	case <-ctx.Done():
		t.Fatalf("waiting for %x: %v", expected, ctx.Err())
	}
}

func udpPacket(source, destination netip.Addr, sourcePort, destinationPort uint16) []byte {
	const payload = "loopback"
	const size = header.UDPMinimumSize + len(payload)
	var packet []byte
	if source.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+size)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)), Protocol: uint8(header.UDPProtocolNumber),
			TTL: 64, SrcAddr: source, DstAddr: destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet = ip
	} else {
		ip := make(header.IPv6, header.IPv6MinimumSize+size)
		ip.Encode(&header.IPv6Fields{
			PayloadLength: uint16(size), TransportProtocol: header.UDPProtocolNumber,
			HopLimit: 64, SrcAddr: source, DstAddr: destination,
		})
		packet = ip
	}
	udp := header.UDP(packet[len(packet)-size:])
	udp.Encode(&header.UDPFields{SrcPort: sourcePort, DstPort: destinationPort, Length: uint16(size)})
	copy(udp.Payload(), payload)
	udp.SetChecksum(^checksum.Checksum(udp, header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), uint16(size))))
	return packet
}
