package tailscale

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ExitNodeStack = engine.ExitStack

type exitNodeDialer struct {
	client   *Client
	name     string
	stableID string
}

func (c *Client) NewExitNodeDialer(name string) N.Dialer {
	return &activeDialer{client: c, dialer: &exitNodeDialer{client: c, name: name}}
}

func (d *exitNodeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if IsMagicDNS(destination.AddrPort()) {
		return d.client.DialMagicDNS(network)
	}
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.DialContext(ctx, network, destination)
}

func (d *exitNodeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if IsMagicDNS(destination.AddrPort()) {
		conn, err := d.client.DialMagicDNS(N.NetworkUDP)
		if err != nil {
			return nil, err
		}
		return bufio.NewUnbindPacketConnWithAddr(conn, destination), nil
	}
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.ListenPacket(ctx, destination)
}

func (d *exitNodeDialer) dialer(ctx context.Context, destination netip.Addr) (N.Dialer, error) {
	var dialer N.Dialer
	err := d.client.change(ctx, func(n *node) error {
		var err error
		dialer, err = d.resolve(n, destination.Unmap())
		return err
	})
	if err != nil {
		return nil, err
	}
	return dialer, nil
}

func (d *exitNodeDialer) resolve(n *node, destination netip.Addr) (N.Dialer, error) {
	if n.state != StateRunning || n.view.Network == nil {
		return nil, ErrNotReady
	}
	if destination.IsValid() {
		if _, prefix := n.view.Route(destination); prefix.Bits() > 0 {
			return n.runtime.PeerDialer, nil
		}
	}
	if d.stableID == "" {
		peer, problem := n.view.findExit(d.name)
		if peer == nil {
			return nil, E.New("exit node ", d.name, ": ", problem)
		}
		if peer.StableID == "" {
			return nil, E.New("exit node ", d.name, " has no stable ID")
		}
		d.stableID = peer.StableID
	}
	peer := n.view.peersByID[d.stableID]
	if peer == nil {
		return nil, E.New("exit node not found: ", d.name)
	}
	if !peer.ExitNodeOption() || peer.UnsignedPeerAPIOnly {
		return nil, E.New("peer is not an approved exit node: ", d.name)
	}
	if peer.Online == nil || !*peer.Online {
		return nil, E.New("exit node offline: ", d.name)
	}
	if destination.IsValid() && !slices.ContainsFunc(peer.AllowedIPs, func(prefix netip.Prefix) bool {
		return prefix.Bits() == 0 && prefix.Contains(destination)
	}) {
		return nil, E.New("exit node ", d.name, " has no default route for ", destination)
	}
	return n.exitStacks.Open(n.session, peer.StableID, peer.Key)
}

func (n *node) pruneExitStacks(view *networkView) {
	err := n.exitStacks.Retain(func(id string) bool {
		if view.Network == nil {
			return false
		}
		for _, peer := range view.Network.Peers {
			if peer.StableID == id {
				return peer.ExitNodeOption() && !peer.UnsignedPeerAPIOnly
			}
		}
		return false
	})
	if err != nil {
		n.runtime.Logger.Warn(err)
	}
}

func (n *node) bindExitStacks(view *networkView) {
	n.exitStacks.Bind(n.session, func(id string) key.NodePublic {
		peer := view.peersByID[id]
		if peer == nil {
			return key.NodePublic{}
		}
		return peer.Key
	})
}
