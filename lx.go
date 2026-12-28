package tailscale

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

// lx: what the diagnostics of sing-box-lx show of a tailnet and the login with
// a new key. Nothing here changes how the node works.

// PeerPath is the way the next packet to a peer would go.
type PeerPath struct {
	Endpoint       netip.AddrPort // direct address
	PeerRelay      string         // "address:vni:N", as in PingResult
	DERPRegionCode string         // the region in use, or the home region of the peer
	LastHandshake  time.Time
	LastActive     time.Time // when the node last sent to the peer
}

// PeerPath reads the current choice of the transport; it sends nothing.
func (c *Client) PeerPath(publicKey key.NodePublic) PeerPath {
	current := c.state()
	if current.session == nil {
		return PeerPath{}
	}
	path, handshake := current.session.Path(publicKey)
	result := PeerPath{LastHandshake: handshake, LastActive: path.LastActive}
	switch {
	case path.VNI != 0:
		result.PeerRelay = F.ToString(path.Endpoint, ":vni:", path.VNI)
	case path.Endpoint.IsValid():
		result.Endpoint = path.Endpoint
	}
	if regions := current.snapshot.Network.DERPMap; regions != nil && path.DERPRegion != 0 {
		if region := regions.Regions[path.DERPRegion]; region != nil {
			result.DERPRegionCode = region.RegionCode
		}
	}
	return result
}

// Warnings returns what is wrong with the node: a rejected auth key, the messages of the control
// server, the exit node that cannot be used and a failed Tailnet Lock check.
func (s *Snapshot) Warnings() []string {
	var warnings []string
	if s.keyRejection != nil {
		warnings = append(warnings, "auth key rejected: "+s.keyRejection.Error())
	}
	if s.Network != nil {
		warnings = append(warnings, s.Network.Health...)
	}
	if s.exitProblem != "" {
		warnings = append(warnings, "exit node unavailable: "+s.exitProblem)
	}
	if s.LockError != nil {
		warnings = append(warnings, s.LockError.Error())
	}
	return warnings
}

// Login registers the node with authKey; an empty key starts an interactive
// login. A rejected key falls back to the interactive one, as at start.
func (c *Client) Login(ctx context.Context, authKey string) error {
	return c.change(ctx, func(n *node) error {
		if n.logout != nil {
			return E.New("logout in progress")
		}
		n.control.SetAuthKey(authKey)
		if authKey == "" {
			n.login()
			return nil
		}
		// n.login with the key in place of the interactive login
		n.pending, n.retry = nil, nil
		n.authURL = ""
		if n.state != StateRunning || n.session == nil {
			n.transition(StateStarting, nil)
		}
		n.control.Login(false)
		return nil
	})
}
