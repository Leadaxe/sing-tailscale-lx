package tunnel

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/cache"

	"go4.org/netipx"
)

type packetFilter struct {
	udp       *cache.LruCache[udpFlow, key.NodePublic]
	fragments *cache.LruCache[fragment, fragmentOwner]
}

type fragmentOwner struct {
	peer  key.NodePublic
	stack bool
}

type udpFlow struct {
	source      netip.AddrPort
	destination netip.AddrPort
}

type fragment struct {
	source      netip.Addr
	destination netip.Addr
	protocol    uint8
	id          uint32
}

func newPacketFilter() packetFilter {
	return packetFilter{
		udp: cache.New(
			cache.WithSize[udpFlow, key.NodePublic](65536),
			cache.WithAge[udpFlow, key.NodePublic](300),
			cache.WithUpdateAgeOnGet[udpFlow, key.NodePublic](),
		),
		fragments: cache.New(
			cache.WithSize[fragment, fragmentOwner](4096),
			cache.WithAge[fragment, fragmentOwner](30),
		),
	}
}

func (t *Tunnel) accept(peer *peerView, p *packet) bool {
	n := peer.network
	source, target := p.source.Addr(), p.destination.Addr()
	local := owns(n.Addresses, target)
	if !local && !slices.ContainsFunc(n.InboundRoutes, func(route netipx.IPRange) bool {
		return route.Contains(target)
	}) {
		return false
	}
	if p.protocol == tsmp {
		if local && !p.continuation && !p.more && !peer.UnsignedPeerAPIOnly && owns(peer.Addresses, source) {
			t.handleTSMP(peer, p)
		}
		return false
	}
	if p.continuation {
		owner, found := t.filter.fragments.Load(p.fragment())
		return found && owner == fragmentOwner{peer: peer.Key}
	}
	if !t.allowFlow(peer, p, local) {
		if p.protocol == tcp && isSyn(p.transport) && local {
			t.reject(p)
		}
		return false
	}
	if p.more {
		t.filter.fragments.Store(p.fragment(), fragmentOwner{peer: peer.Key})
	}
	return true
}

func (f *packetFilter) ownedByStack(stack Stack, peer key.NodePublic, p *packet) bool {
	owner := fragmentOwner{peer: peer, stack: true}
	if p.continuation {
		recorded, found := f.fragments.Load(p.fragment())
		return found && recorded == owner
	}
	protocol, local, remote := p.protocol, p.destination, p.source
	if p.isICMPError() {
		original, valid := p.embeddedPacket()
		if !valid {
			return false
		}
		protocol, local, remote = original.protocol, original.source, original.destination
	}
	if protocol == udp {
		if routedPeer, found := f.udp.Load(udpFlow{remote, local}); found && routedPeer == peer {
			return false
		}
	}
	if !stack.HasEndpoint(protocol, local, remote) {
		return false
	}
	if p.more {
		f.fragments.Store(p.fragment(), owner)
	}
	return true
}

func (t *Tunnel) allowFlow(peer *peerView, p *packet, local bool) bool {
	if local && p.protocol == tcp && p.destination.Port() != 0 && uint32(p.destination.Port()) == t.peerAPIPort.Load() {
		return owns(peer.Addresses, p.source.Addr())
	}
	if peer.UnsignedPeerAPIOnly {
		return false
	}
	switch p.protocol {
	case tcp:
		if !isSyn(p.transport) {
			return true
		}
	case udp:
		if owner, found := t.filter.udp.Load(udpFlow{p.source, p.destination}); found && owner == peer.Key {
			return true
		}
	case icmp4, icmp6:
		if p.isICMPError() {
			return true
		}
		if p.isEchoReply() {
			return !local || !t.pings.handleEchoReply(p)
		}
		if !p.isEchoRequest() {
			return false
		}
	}
	return !peer.IsJailed && peer.network.Policy.Allow(p.protocol, p.source, p.destination)
}

func isSyn(transport []byte) bool {
	return header.TCP(transport).Flags()&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn
}
