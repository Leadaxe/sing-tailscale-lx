package transport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	wireguard "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type relayNode struct {
	*transport.Transport
	config  peer.Config
	peers   map[key.NodePublic]*transport.Peer
	packets chan []byte
}

func (n *relayNode) update(config transport.Config) {
	peers := n.Prepare(config)
	n.Commit()
	n.peers = make(map[key.NodePublic]*transport.Peer, len(peers))
	for i, p := range peers {
		n.peers[config.Peers[i].Key] = p
	}
}

func TestPeerRelay(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	server, err := derp.NewServer(derp.ServerOptions{
		Context: ctx, Logger: logger.NOP(), PrivateKey: key.NewNode(),
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewTLSServer(server.Handler())
	t.Cleanup(httpServer.Close)
	t.Cleanup(func() { server.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(httpServer.Certificate())
	address := httpServer.Listener.Addr().(*net.TCPAddr).AddrPort()
	region := &derp.Region{RegionID: 1, Nodes: []*derp.Node{{Name: "local", RegionID: 1, HostName: address.Addr().String(), DERPPort: int(address.Port()), STUNPort: -1}}}
	regions := &derp.Map{Regions: map[int]*derp.Region{1: region}}

	relaySocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relaySocket.Close() })
	relayAddress := relaySocket.LocalAddr().(*net.UDPAddr).AddrPort()
	relayPort := relayAddress.Port()
	newNode := func(relay bool) *relayNode {
		t.Helper()
		listener := net.ListenConfig{Control: control.DisableUDPNetReset()}
		env := transport.Environment{
			Logger:          logger.NOP(),
			DERPDialer:      N.SystemDialer,
			TLSConfig:       &tls.Config{RootCAs: roots},
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
		}
		env.ListenPacket = func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
			if network == "udp4" && address.Port() == relayPort && relay {
				return relaySocket, nil
			}
			return listener.ListenPacket(ctx, network, address.String())
		}
		opt := transport.Options{
			Context:         ctx,
			Environment:     env,
			PrivateKey:      key.NewNode(),
			DiscoKey:        key.NewDisco(),
			OnNetworkChange: func(transport.NetworkInfo) {},
		}
		if relay {
			opt.RelayServerPort = &relayPort
			opt.RelayServerStaticEndpoints = []netip.AddrPort{relayAddress}
		}
		paths := transport.New(opt)
		n := &relayNode{Transport: paths, config: peer.Config{Key: opt.PrivateKey.Public(), DiscoKey: opt.DiscoKey.Public(), HomeDERP: 1}, packets: make(chan []byte, 1)}
		err := n.Resume(func(packets []wireguard.Datagram) {
			for _, packet := range packets {
				select {
				case n.packets <- bytes.Clone(packet.Buffer.Bytes()):
				case <-ctx.Done():
				}
				packet.Buffer.Release()
			}
		}, func(context.Context) error { return n.Rebind() })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Suspend)
		return n
	}
	a, b, relay := newNode(false), newNode(false), newNode(true)
	a.config.Relay = true
	a.update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}})
	b.update(transport.Config{DERPMap: regions, Peers: []peer.Config{a.config}})
	relay.update(transport.Config{DERPMap: regions, Peers: []peer.Config{a.config, b.config}})
	ping := func(src, dst *relayNode, viaRelay bool) {
		t.Helper()
		for {
			probe, stop := context.WithTimeout(ctx, 200*time.Millisecond)
			pong, err := src.Ping(probe, dst.config.Key)
			stop()
			if err == nil && (viaRelay && pong.Endpoint == relayAddress || !viaRelay && pong.DERPRegionID == 1) {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("wait for path, peer relay=%v, last response %+v, error %v", viaRelay, pong, err)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	send := func(src, dst *relayNode) {
		t.Helper()
		payload := []byte("peer relay")
		endpoint := src.peers[dst.config.Key]
		options := N.NewReadWaitOptions(nil, endpoint)
		packet := options.NewBufferSize(len(payload))
		packet.Write(payload)
		options.PostReturn(packet)
		if err := endpoint.Send([]*buf.Buffer{packet}); err != nil {
			t.Fatal(err)
		}
		select {
		case data := <-dst.packets:
			if !bytes.Equal(data, payload) {
				t.Fatalf("got %x, want %x", data, payload)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	ping(a, b, false)
	ping(a, relay, false)
	send(a, b)
	relay.config.RelayTarget = true
	a.update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}})
	ping(a, b, true)
	ping(b, a, true)
	send(a, b)
	send(b, a)
	a.update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}, RelayClientDisabled: true})
	ping(a, b, false)
	send(a, b)
}
