package engine

import (
	"io"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type ExitStack interface {
	tunnel.Stack
	N.Dialer
	io.Closer
	WriteInboundBuffers(packets []*buf.Buffer) error
	UpdateAddresses(addresses []netip.Prefix) error
}

type ExitStacks struct {
	New func(addresses []netip.Prefix, write func(packets []*buf.Buffer)) (ExitStack, error)

	addresses []netip.Prefix
	stacks    map[string]*exitStack
}

type exitStack struct {
	ExitStack
	peer atomic.Pointer[Peer]
}

func (s *ExitStacks) Open(session *Session, stableID string, nodeKey key.NodePublic) (ExitStack, error) {
	if exit := s.stacks[stableID]; exit != nil {
		return exit, nil
	}
	peer := session.device.Peer(nodeKey)
	if peer == nil {
		return nil, E.New("exit node unavailable: ", stableID)
	}
	exit := new(exitStack)
	stack, err := s.New(s.addresses, exit.writeOutbound)
	if err != nil {
		return nil, E.Cause(err, "create stack for exit node ", stableID)
	}
	exit.ExitStack = stack
	exit.bind(session, peer)
	if s.stacks == nil {
		s.stacks = make(map[string]*exitStack)
	}
	s.stacks[stableID] = exit
	return exit, nil
}

func (s *ExitStacks) Bind(session *Session, nodeKey func(stableID string) key.NodePublic) {
	for stableID, exit := range s.stacks {
		exit.bind(session, session.device.Peer(nodeKey(stableID)))
	}
}

func (s *ExitStacks) UpdateAddresses(addresses []netip.Prefix) error {
	s.addresses = addresses
	for stableID, exit := range s.stacks {
		if err := exit.UpdateAddresses(addresses); err != nil {
			return E.Cause(err, "update addresses for exit node ", stableID)
		}
	}
	return nil
}

func (s *ExitStacks) Retain(keep func(stableID string) bool) error {
	var closeErr error
	for stableID, exit := range s.stacks {
		if keep(stableID) {
			continue
		}
		delete(s.stacks, stableID)
		exit.bind(nil, nil)
		if err := exit.Close(); err != nil {
			closeErr = E.Errors(closeErr, E.Cause(err, "close stack for exit node ", stableID))
		}
	}
	return closeErr
}

func (s *exitStack) bind(session *Session, peer *Peer) {
	previous := s.peer.Load()
	if previous == peer {
		return
	}
	if previous != nil {
		previous.SetUnmatchedReceiver(nil)
		previous.State().exit.Store(nil)
	}
	if peer != nil {
		peer.State().exit.Store(s)
		peer.SetUnmatchedReceiver(func(packets []*buf.Buffer) error {
			return session.deliver(peer.State(), packets, false)
		})
	}
	s.peer.Store(peer)
}

func (s *exitStack) writeOutbound(packets []*buf.Buffer) {
	peer := s.peer.Load()
	if peer == nil {
		buf.ReleaseMulti(packets)
		return
	}
	buf.ReleaseMulti(peer.WriteBuffers(packets))
}
