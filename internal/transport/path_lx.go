package transport

import (
	"net/netip"
	"time"
)

// PeerPath is the way the next packet to a peer would go. lx: diagnostics.
type PeerPath struct {
	// Endpoint is the direct address, or the peer relay when VNI is not zero;
	// invalid when neither is confirmed and packets go through DERP.
	Endpoint netip.AddrPort
	VNI      uint32
	// DERPRegion is the region in use, or the home region of the peer.
	DERPRegion int
	// LastActive is when the node last sent to the peer; zero: never.
	LastActive time.Time
}

func (p *Peer) Path() PeerPath {
	now := time.Now()
	p.access.Lock()
	defer p.access.Unlock()
	result := PeerPath{DERPRegion: p.config.HomeDERP, LastActive: p.lastActive}
	switch {
	case p.config.WireGuardOnly:
		result.Endpoint = p.roaming.address
	case p.best.fresh(now):
		result.Endpoint, result.VNI = p.best.address, p.best.vni
	case p.derpRegion != 0:
		result.DERPRegion = p.derpRegion
	}
	return result
}
