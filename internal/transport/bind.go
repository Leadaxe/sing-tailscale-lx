package transport

import (
	"cmp"
	"context"
	"time"

	"github.com/sagernet/sing-wireguard/udp"
	E "github.com/sagernet/sing/common/exceptions"
)

const detourRetryInterval = 5 * time.Second

type binding struct {
	ctx     context.Context
	cancel  context.CancelFunc
	sockets sockets
	local   localNetwork
	created time.Time
	history surveyHistory
}

func (t *Transport) Rebind() error {
	t.unbind()
	local := readLocalNetwork(t.env.peerInterfaces())
	mtu := max(t.mtu, min(local.mtu, maxDiscoProbeSize))
	ctx, cancel := context.WithCancel(t.ctx)
	if t.relay != nil {
		if err := t.relay.resume(ctx, t, mtu); err != nil {
			t.env.Logger.Warn(E.Cause(err, "listen for peer relay"))
		}
	}
	sockets, err := t.listenPeers(ctx, mtu)
	switch {
	case err != nil && t.env.UDPDetour != nil:
		t.env.Logger.Debug(E.Cause(err, "open UDP detour for peer traffic"))
		t.rebindAfter(ctx, detourRetryInterval)
	case err != nil:
		cancel()
		if t.relay != nil {
			t.relay.suspend()
		}
		return E.Cause(err, "listen for peer traffic")
	case t.env.UDPDetour != nil:
		t.env.Logger.Debug("using UDP detour for peer traffic")
	default:
		for index, socket := range sockets {
			if socket != nil {
				t.ports[index] = socket.LocalPort()
			}
		}
		t.env.Logger.Debug("listening for peer traffic on UDP ports ", sockets[0].LocalPort(), " (IPv4) and ", sockets[1].LocalPort(), " (IPv6)")
	}
	local.endpoints = sockets.endpoints(local.interfaces)
	active := &binding{
		ctx:     ctx,
		cancel:  cancel,
		sockets: sockets,
		local:   local,
		created: time.Now(),
	}
	t.invalidate()
	t.active.Store(active)
	t.network.rebind(active)
	for _, socket := range sockets {
		if socket != nil {
			socket.StartReaders(&t.wait, func(socket *udp.Socket) { t.readUDP(active, socket, mtu) })
		}
	}
	return nil
}

func (t *Transport) listenPeers(ctx context.Context, mtu int) (sockets, error) {
	opened, err := t.listenSockets(ctx, t.listenPort, cmp.Or(t.ports[0], t.ports[1]), mtu, t.headroom)
	if t.listenPort == 0 || t.env.UDPDetour != nil || opened[0] != nil && opened[1] != nil {
		return opened, err
	}
	var previous uint16
	for index, socket := range opened {
		if socket == nil {
			previous = cmp.Or(previous, t.ports[index])
		}
	}
	fallback, fallbackErr := t.listenSockets(ctx, 0, previous, mtu, t.headroom)
	if fallbackErr != nil {
		if err != nil {
			err = E.Errors(err, fallbackErr)
		}
		return opened, err
	}
	if err != nil {
		t.env.Logger.Warn(E.Cause(err, "listen on UDP port ", t.listenPort))
	}
	for index, socket := range fallback {
		if opened[index] == nil {
			opened[index] = socket
		} else if socket != nil {
			socket.Close()
		}
	}
	return opened, nil
}

func (t *Transport) rebindAfter(ctx context.Context, delay time.Duration) {
	rebind := t.rebind
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		rebind(ctx)
	}()
}

func (t *Transport) unbind() {
	if active := t.active.Swap(nil); active != nil {
		active.cancel()
		active.sockets.close()
		if t.relay != nil {
			t.relay.suspend()
		}
	}
}
