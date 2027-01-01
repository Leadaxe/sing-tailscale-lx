package controlclient

import (
	"context"
	"maps"
	"net/http"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type lockInfo struct {
	Head     string
	Disabled bool
}

type lockRequest struct {
	Version int
	NodeKey key.NodePublic
	Head    string
}

func (c *Client) syncLock(ctx context.Context, nodeKey key.NodePublic, info *lockInfo) error {
	authority := c.options.TailnetLock
	request := lockRequest{Version: control.CapabilityVersion, NodeKey: nodeKey, Head: authority.Head()}
	disabled := info == nil || info.Disabled
	if request.Head == "" && disabled || request.Head != "" && !disabled && request.Head == info.Head {
		return nil
	}
	rpc := func(path string, input, output any) error {
		rpcCtx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		return c.rpc(rpcCtx, http.MethodGet, path, input, output, nodeKey)
	}
	if disabled || request.Head == "" {
		c.options.Logger.TraceContext(ctx, "request Tailnet Lock bootstrap")
		var bootstrap struct {
			GenesisAUM        []byte
			DisablementSecret []byte
		}
		err := rpc("/machine/tka/bootstrap", request, &bootstrap)
		if err != nil {
			return err
		}
		if disabled {
			err = authority.Disable(ctx, bootstrap.DisablementSecret)
			if err == nil {
				return nil
			}
			c.options.Logger.WarnContext(ctx, E.Cause(err, "disable Tailnet Lock"))
		} else {
			err = authority.Bootstrap(ctx, bootstrap.GenesisAUM)
			if err != nil {
				return err
			}
			request.Head = authority.Head()
		}
	}

	offer := struct {
		lockRequest
		Ancestors []string
	}{request, authority.Ancestors()}
	var remote tailnetlock.Offer
	c.options.Logger.TraceContext(ctx, "synchronize Tailnet Lock authority")
	err := rpc("/machine/tka/sync/offer", offer, &remote)
	if err != nil {
		return err
	}
	missing, err := authority.Merge(ctx, remote)
	if err != nil {
		return err
	}
	request.Head = authority.Head()
	send := struct {
		lockRequest
		MissingAUMs [][]byte
		Interactive bool
	}{request, missing, false}
	var result struct {
		Head string
	}
	err = rpc("/machine/tka/sync/send", send, &result)
	if err != nil {
		return err
	}
	if result.Head != request.Head {
		c.options.Logger.WarnContext(ctx, "Tailnet Lock authority has not converged")
	}
	return nil
}

func (c *Client) filterPeers(network *control.NetworkMap) error {
	self := tailnetlock.SignedNode{Key: network.Self.Key, Signature: network.Self.KeySignature}
	peers := make([]tailnetlock.SignedNode, 0, len(network.Peers))
	for _, peer := range network.Peers {
		peers = append(peers, tailnetlock.SignedNode{Key: peer.Key, Signature: peer.KeySignature})
	}
	rejected, err := c.options.TailnetLock.VerifyNodes(self, peers)
	if len(rejected) != 0 {
		network.Peers = maps.Clone(network.Peers)
		maps.DeleteFunc(network.Peers, func(_ int64, peer *control.Node) bool { return rejected[peer.Key] })
	}
	return err
}
