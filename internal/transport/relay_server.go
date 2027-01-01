package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/crypto/blake2s"
)

type relayServer struct {
	listenPort uint16
	port       uint16
	sockets    sockets
	privateKey key.DiscoPrivate
	publicKey  key.DiscoPublic
	secret     [blake2s.Size]byte
	static     []netip.AddrPort
	stun       stunClient
	samples    chan networkSample
	access     sync.Mutex
	disabled   bool
	addresses  []netip.AddrPort
	serial     uint64
	byVNI      map[uint32]*allocation
	byClients  map[[2]key.DiscoPublic]*allocation
	wait       sync.WaitGroup
}

type allocation struct {
	endpoint relayEndpoint
	sides    [2]participant
	expires  time.Time
}

type participant struct {
	shared     key.Shared
	generation uint32
	bound      netip.AddrPort
	lastPacket time.Time
}

func newRelayServer(port uint16, static []netip.AddrPort) *relayServer {
	privateKey := key.NewDisco()
	var secret [blake2s.Size]byte
	rand.Read(secret[:])
	return &relayServer{
		listenPort: port,
		privateKey: privateKey,
		publicKey:  privateKey.Public(),
		secret:     secret,
		static:     static,
		stun:       newSTUNClient(),
		samples:    make(chan networkSample, 1),
		byVNI:      make(map[uint32]*allocation),
		byClients:  make(map[[2]key.DiscoPublic]*allocation),
	}
}

func (r *relayServer) resume(ctx context.Context, transport *Transport, maxPacketSize int) error {
	env := transport.env
	sockets, err := transport.listenSockets(ctx, r.listenPort, r.port, maxPacketSize, 0)
	r.sockets = sockets
	if err != nil {
		r.access.Lock()
		r.addresses = nil
		r.access.Unlock()
		return err
	}
	r.port = sockets.port()
	r.setAddresses(nil)
	r.expire(time.Now())
	for _, socket := range sockets {
		if socket != nil {
			socket.StartReaders(&r.wait, func(socket *udp.Socket) {
				if err := r.read(socket, maxPacketSize); ctx.Err() == nil && !socket.Closed() {
					env.Logger.Warn("receive UDP relay: ", err)
					if env.UDPDetour == nil {
						transport.rebindAfter(ctx, 0)
					}
				}
			})
		}
	}
	r.wait.Go(func() { r.run(ctx) })
	return nil
}

func (r *relayServer) observe(sample networkSample) {
	select {
	case <-r.samples:
	default:
	}
	r.samples <- sample
}

func (r *relayServer) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r.expire(now)
		case sample := <-r.samples:
			addresses := r.sockets.endpoints(sample.local)
			probeCtx, cancel := context.WithTimeout(ctx, time.Second)
			for _, server := range sample.servers {
				if !server.IsValid() {
					continue
				}
				if result, err := r.stun.probe(probeCtx, r.sockets, server); err == nil {
					addresses = append(addresses, result.mapped)
				}
			}
			cancel()
			r.setAddresses(addresses)
		}
	}
}

func (r *relayServer) suspend() {
	r.sockets.close()
	r.wait.Wait()
}

func (r *relayServer) setAddresses(addresses []netip.AddrPort) {
	r.access.Lock()
	r.addresses = common.Uniq(append(addresses, r.static...))
	r.access.Unlock()
}

func (r *relayServer) allocate(clients [2]key.DiscoPublic, now time.Time) (relayEndpoint, bool) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.disabled || len(r.addresses) == 0 {
		return relayEndpoint{}, false
	}
	if bytes.Compare(clients[0][:], clients[1][:]) > 0 {
		clients[0], clients[1] = clients[1], clients[0]
	}
	if lease := r.byClients[clients]; lease != nil {
		if now.Before(lease.expires) {
			lease.endpoint.addresses = r.addresses
			return lease.endpoint, true
		}
		delete(r.byVNI, lease.endpoint.vni)
	}
	lease := new(allocation)
	for index, public := range clients {
		shared, err := r.privateKey.Shared(public)
		if err != nil {
			return relayEndpoint{}, false
		}
		lease.sides[index].shared = shared
	}
	var vni uint32
	for vni == 0 || r.byVNI[vni] != nil {
		vni = newGeneration() & 0xffffff
	}
	r.serial++
	lease.endpoint = relayEndpoint{
		server: r.publicKey, clients: clients, serial: r.serial, vni: vni,
		bindLifetime: 30 * time.Second, idleLifetime: 5 * time.Minute, addresses: r.addresses,
	}
	lease.expires = now.Add(lease.endpoint.bindLifetime)
	r.byClients[clients] = lease
	r.byVNI[vni] = lease
	return lease.endpoint, true
}

func (r *relayServer) setDisabled(disabled bool) {
	r.access.Lock()
	if disabled && !r.disabled {
		clear(r.byVNI)
		clear(r.byClients)
	}
	r.disabled = disabled
	r.access.Unlock()
}

func (r *relayServer) expire(now time.Time) {
	r.access.Lock()
	defer r.access.Unlock()
	for id, lease := range r.byVNI {
		if now.After(lease.expires) {
			delete(r.byVNI, id)
			delete(r.byClients, lease.endpoint.clients)
		}
	}
}

func (r *relayServer) read(socket *udp.Socket, mtu int) error {
	for {
		packets, sources, err := socket.ReadPackets()
		if N.IsPacketTooBig(err) {
			continue
		}
		if err != nil {
			return err
		}
		batch := packets[:0]
		var destination netip.AddrPort
		for i, packet := range packets {
			if packet.Len() > mtu {
				packet.Release()
				continue
			}
			target := r.forward(sources[i].Unwrap().AddrPort(), packet.Bytes())
			if !target.IsValid() {
				packet.Release()
				continue
			}
			if len(batch) != 0 && target != destination {
				r.sockets.send(batch, destination)
				batch = batch[:0]
			}
			destination = target
			batch = append(batch, packet)
		}
		if len(batch) != 0 {
			r.sockets.send(batch, destination)
		}
	}
}

func (r *relayServer) forward(source netip.AddrPort, packet []byte) netip.AddrPort {
	if stun.Is(packet) {
		r.stun.receive(source, packet)
		return netip.AddrPort{}
	}
	header, ok := parseGeneve(packet)
	if !ok {
		return netip.AddrPort{}
	}
	now := time.Now()
	r.access.Lock()
	lease := r.byVNI[header.vni]
	if lease == nil || now.After(lease.expires) {
		r.access.Unlock()
		return netip.AddrPort{}
	}
	if header.control {
		reply := lease.handshake(r.secret, source, packet[geneveSize:], now)
		r.access.Unlock()
		if len(reply) != 0 {
			r.sockets.send([]*buf.Buffer{buf.As(reply)}, source)
		}
		return netip.AddrPort{}
	}
	target := lease.target(source, now)
	r.access.Unlock()
	return target
}

func relayChallenge(secret [blake2s.Size]byte, source netip.AddrPort, payload []byte) [blake2s.Size]byte {
	mac := common.Must1(blake2s.New256(secret[:]))
	mac.Write(payload[2:42])
	mac.Write(common.Must1(source.MarshalBinary()))
	return [blake2s.Size]byte(mac.Sum(nil))
}

func (a *allocation) handshake(secret [blake2s.Size]byte, source netip.AddrPort, packet []byte, now time.Time) []byte {
	disco := key.DiscoPublic(packet[len(discoMagic):])
	var index int
	switch disco {
	case a.endpoint.clients[0]:
	case a.endpoint.clients[1]:
		index = 1
	default:
		return nil
	}
	client := &a.sides[index]
	other := &a.sides[1-index]
	payload, ok := client.shared.Open(packet[discoHeader:])
	if !ok || len(payload) < 74 || binary.BigEndian.Uint32(payload[2:]) != a.endpoint.vni || key.DiscoPublic(payload[10:]) != a.endpoint.clients[1-index] {
		return nil
	}
	generation := binary.BigEndian.Uint32(payload[6:])
	if generation == 0 {
		return nil
	}
	switch payload[0] {
	case discoBind:
		client.generation = generation
		payload[0] = discoChallenge
		challenge := relayChallenge(secret, source, payload)
		copy(payload[42:], challenge[:])
		return sealDisco(a.endpoint.server, client.shared, payload, a.endpoint.vni, true)
	case discoAnswer:
		if generation == client.generation && relayChallenge(secret, source, payload) == [blake2s.Size]byte(payload[42:]) {
			client.bound = source
			client.generation = 0
			client.lastPacket = now
			if other.bound.IsValid() {
				a.expires = other.lastPacket.Add(a.endpoint.idleLifetime)
			}
		}
	}
	return nil
}

func (a *allocation) target(source netip.AddrPort, now time.Time) netip.AddrPort {
	for i := range a.sides {
		side := &a.sides[i]
		other := &a.sides[1-i]
		if side.bound == source && other.bound.IsValid() {
			side.lastPacket = now
			a.expires = other.lastPacket.Add(a.endpoint.idleLifetime)
			return other.bound
		}
	}
	return netip.AddrPort{}
}
