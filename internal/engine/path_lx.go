package engine

import (
	"time"

	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
)

// noteSession records the time of a handshake around the callback upstream
// gives the peer. lx: diagnostics.
func (s *Session) noteSession(node key.NodePublic, next func() *buf.Buffer) func() *buf.Buffer {
	return func() *buf.Buffer {
		if entry := s.device.Peer(node); entry != nil {
			entry.State().session.Store(time.Now().UnixNano())
		}
		if next == nil {
			return nil
		}
		return next()
	}
}

// Path returns the path to the peer and the time of its last handshake.
func (s *Session) Path(node key.NodePublic) (path transport.PeerPath, handshake time.Time) {
	entry := s.device.Peer(node)
	if entry == nil {
		return
	}
	state := entry.State()
	if nanoseconds := state.session.Load(); nanoseconds != 0 {
		handshake = time.Unix(0, nanoseconds)
	}
	return state.path.Path(), handshake
}
