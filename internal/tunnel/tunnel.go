package tunnel

import (
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"

	"go4.org/netipx"
)

const DefaultMTU = 1280

type Writer interface {
	NewPacket(size int) *buf.Buffer
	WriteBuffers([]*buf.Buffer) []*buf.Buffer
	Done() <-chan struct{}
}

type DiscoPeer interface {
	SetDiscoKey(key.DiscoPublic)
}

type Network struct {
	Addresses     []netip.Prefix
	InboundRoutes []netipx.IPRange
	Policy        *policy.Policy
}

type Peer struct {
	view atomic.Pointer[peerView]
	tx   atomic.Int64
	rx   atomic.Int64
}

type peerView struct {
	*peer.Config
	network *Network
	disco   DiscoPeer
}

type Stack interface {
	HasEndpoint(protocol uint8, local, remote netip.AddrPort) bool
}

type InboundVerdict uint8

const (
	InboundDrop InboundVerdict = iota
	InboundDevice
	InboundStack
)

type Stats struct {
	TxBytes int64
	RxBytes int64
	Active  bool
}

type Tunnel struct {
	writer      Writer
	peerAPIPort atomic.Uint32
	discoKey    key.DiscoPublic
	filter      packetFilter
	pings       pingTable
}

func New(writer Writer, discoKey key.DiscoPublic) *Tunnel {
	return &Tunnel{
		writer:   writer,
		discoKey: discoKey,
		filter:   newPacketFilter(),
		pings:    pingTable{pending: make(map[pingID]chan uint16)},
	}
}

func (t *Tunnel) SetPeerAPIPort(port uint16) {
	t.peerAPIPort.Store(uint32(port))
}

func (p *Peer) Configure(network *Network, config *peer.Config, disco DiscoPeer) {
	p.view.Store(&peerView{Config: config, network: network, disco: disco})
}

func (n *Network) IsLocalAddress(address netip.Addr) bool {
	return owns(n.Addresses, address)
}

func (p *Peer) Stats(active bool) Stats {
	return Stats{TxBytes: p.tx.Load(), RxBytes: p.rx.Load(), Active: active}
}

func (t *Tunnel) Inbound(peer *Peer, buffer *buf.Buffer, routed bool, stack Stack) InboundVerdict {
	view := peer.view.Load()
	p, valid := parsePacket(buffer.Bytes())
	if !valid || owns(view.network.Addresses, p.source.Addr()) {
		return InboundDrop
	}
	peer.rx.Add(int64(buffer.Len()))
	if target := p.destination.Addr(); target == masquerade(view.Config, target) {
		local := view.network.localAddress(target)
		if !local.IsValid() {
			return InboundDrop
		}
		p.rewriteAddress(false, local)
	}
	switch {
	case stack != nil && !view.UnsignedPeerAPIOnly && owns(view.network.Addresses, p.destination.Addr()) &&
		(!routed || t.filter.ownedByStack(stack, view.Key, &p)):
		return InboundStack
	case routed && t.accept(view, &p):
		return InboundDevice
	default:
		return InboundDrop
	}
}

func (t *Tunnel) Outbound(peer *Peer, buffer *buf.Buffer, routed bool) wireguard.Verdict {
	p, valid := parsePacket(buffer.Bytes())
	if !valid {
		return wireguard.Drop
	}
	view := peer.view.Load()
	if owns(view.network.Addresses, p.destination.Addr()) {
		return wireguard.Unmatched
	}
	if p.protocol == udp && !p.continuation {
		flow := udpFlow{p.destination, p.source}
		if routed {
			t.filter.udp.Store(flow, struct{}{})
		} else {
			t.filter.udp.Delete(flow)
		}
	}
	if source := masquerade(view.Config, p.source.Addr()); source.IsValid() && owns(view.network.Addresses, p.source.Addr()) {
		p.rewriteAddress(true, source)
	}
	peer.tx.Add(int64(buffer.Len()))
	return wireguard.Send
}

func (n *Network) localAddress(remote netip.Addr) netip.Addr {
	return n.LocalAddress(remote.Is6())
}

func (n *Network) LocalAddress(ipv6 bool) netip.Addr {
	return common.Find(n.Addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().Is6() == ipv6
	}).Addr()
}

func owns(addresses []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr() == address
	})
}
