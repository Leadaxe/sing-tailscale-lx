package derp

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

func presence(peer key.NodePublic, address netip.AddrPort, info clientHello, notIdeal bool) frame {
	var flags byte
	switch {
	case info.MeshKey != "":
		flags = 2
	case info.IsProber:
		flags = 4
	default:
		flags = 1
	}
	if notIdeal {
		flags |= 8
	}
	f := newFrame(peerPresent, keySize+16+2+2+len(info.AppName))
	copy(f.payload(), peer[:])
	extra := f.payload()[keySize:]
	ip := address.Addr().As16()
	copy(extra, ip[:])
	binary.BigEndian.PutUint16(extra[16:], address.Port())
	extra[18] = flags
	extra[19] = byte(len(info.AppName))
	copy(extra[20:], info.AppName)
	return f
}

func (c *serverConn) notify(update []byte) {
	c.updateAccess.Lock()
	c.updates = append(c.updates, update...)
	c.updateAccess.Unlock()
	select {
	case c.updated <- struct{}{}:
	default:
	}
}

type meshRoute struct {
	outgoing outbox
	done     <-chan struct{}
}

func (r *meshRoute) forward(packet *buf.Buffer) {
	select {
	case r.outgoing <- packet:
	case <-r.done:
		packet.Release()
	}
}

func (s *Server) handleMesh(peer *serverConn, packet *buf.Buffer) {
	f := frame(packet.Bytes())
	switch f[0] {
	case forwardPacket:
		source := key.NodePublic(f.payload())
		destination := key.NodePublic(f.payload()[keySize:])
		if recipient := s.activeClient(destination); recipient != nil {
			packet.Advance(headerSize + 2*keySize)
			prependPacket(packet, recvPacket, source)
			s.deliver(source, recipient, packet)
			return
		}
	case watchConns:
		s.watchers[peer] = struct{}{}
		var snapshot []byte
		for _, connections := range s.clients {
			snapshot = append(snapshot, connections[len(connections)-1].present...)
		}
		peer.notify(snapshot)
	case closePeer:
		for _, target := range s.clients[key.NodePublic(f.payload())] {
			target.cancel()
		}
	}
	packet.Release()
}

func (s *Server) AddMesh(host string, dialContext func(ctx context.Context) (net.Conn, error)) error {
	if s.options.MeshKey.IsZero() {
		return E.New("missing DERP mesh key")
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	s.wait.Go(func() {
		reconnect(s.ctx, s.options.Logger, host, nil, func() error {
			ctx, cancel := context.WithTimeout(s.ctx, connectTimeout)
			defer cancel()
			raw, err := dialContext(ctx)
			if err != nil {
				return err
			}
			conn, err := dial(ctx, raw, dialOptions{
				host:       host,
				privateKey: s.options.PrivateKey,
				meshKey:    s.options.MeshKey.String(),
			})
			if err != nil {
				return err
			}
			if conn.peer == s.public {
				conn.Close()
				return nil
			}
			return s.watchMesh(conn)
		})
	})
	return nil
}

func (s *Server) watchMesh(conn *ClientConn) error {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	route := &meshRoute{outgoing: make(outbox, queueCapacity), done: ctx.Done()}
	defer route.outgoing.drain()
	route.outgoing.enqueue(newFrame(watchConns, 0))
	err := runSession(ctx, conn, route.outgoing, func(packet *buf.Buffer) error {
		defer packet.Release()
		f := frame(packet.Bytes())
		s.access.Lock()
		defer s.access.Unlock()
		switch f[0] {
		case peerPresent:
			peer := key.NodePublic(f.payload())
			if peer != s.public && peer != conn.peer {
				s.remote[peer] = route
			}
		case peerGone:
			peer := key.NodePublic(f.payload())
			if s.remote[peer] == route {
				delete(s.remote, peer)
				s.disconnected(peer)
			}
		}
		return nil
	})
	s.access.Lock()
	for peer, current := range s.remote {
		if current == route {
			delete(s.remote, peer)
			s.disconnected(peer)
		}
	}
	s.access.Unlock()
	return err
}
