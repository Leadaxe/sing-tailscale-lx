package transport

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

type stunClient struct {
	access  sync.Mutex
	pending map[[12]byte]stunRequest
}

type stunRequest struct {
	server netip.AddrPort
	reply  chan netip.AddrPort
}

func newSTUNClient() stunClient {
	return stunClient{pending: make(map[[12]byte]stunRequest)}
}

func (n *stunClient) receive(source netip.AddrPort, packet []byte) {
	tx, mapped, err := stun.ParseResponse(packet)
	if err != nil {
		return
	}
	n.access.Lock()
	request, ok := n.pending[tx]
	if ok && request.server == source {
		delete(n.pending, tx)
		request.reply <- mapped
	}
	n.access.Unlock()
}

func (n *stunClient) probe(ctx context.Context, sockets sockets, server netip.AddrPort) (measurement, error) {
	var tx [12]byte
	rand.Read(tx[:])
	packet := stun.Request(tx)
	reply := make(chan netip.AddrPort, 1)
	n.access.Lock()
	n.pending[tx] = stunRequest{server: server, reply: reply}
	n.access.Unlock()
	defer func() {
		n.access.Lock()
		delete(n.pending, tx)
		n.access.Unlock()
	}()
	start := time.Now()
	if err := sockets.send([]*buf.Buffer{buf.As(packet)}, server); err != nil {
		return measurement{}, err
	}
	select {
	case mapped := <-reply:
		return measurement{server: server, mapped: mapped, latency: time.Since(start)}, nil
	case <-ctx.Done():
		return measurement{}, ctx.Err()
	}
}

func (n *networkSurvey) measureSTUN(active *binding, regions []*derp.Region, home int, recent map[int]float64, measureAll bool) []measurement {
	ctx, cancel := context.WithTimeout(active.ctx, 1500*time.Millisecond)
	defer cancel()
	var wait sync.WaitGroup
	var access sync.Mutex
	var results []measurement
	for _, region := range regions {
		nodes := common.Filter(region.Nodes, func(node *derp.Node) bool { return node.STUNPort >= 0 })
		if len(nodes) == 0 {
			continue
		}
		attempts := 2
		if region.RegionID == home {
			attempts = 4
		} else if measureAll {
			attempts = 3
		}
		interval := max(100*time.Millisecond, time.Duration(1.2*recent[region.RegionID]*float64(time.Second)))
		resolve := common.Map(nodes, func(node *derp.Node) func() []netip.Addr {
			return sync.OnceValue(func() []netip.Addr {
				addresses, err := node.LookupAddresses(ctx, n.env.Lookup)
				if err != nil && active.ctx.Err() == nil {
					n.env.Logger.Trace("resolve STUN server ", node.HostName, " for DERP ", region.RegionID, ": ", err)
				}
				return addresses
			})
		})
		for _, ipv6 := range []bool{false, true} {
			sameFamily := func(address netip.Addr) bool { return address.Is6() == ipv6 }
			wait.Go(func() {
				pending, replied := context.WithCancel(ctx)
				defer replied()
				var probes sync.WaitGroup
				defer probes.Wait()
				for attempt := range attempts {
					if attempt != 0 {
						select {
						case <-pending.Done():
							return
						case <-time.After(interval):
						}
					}
					index := attempt % len(nodes)
					addresses := common.Filter(nodes[index].StaticAddresses(), sameFamily)
					if len(addresses) == 0 {
						addresses = common.Filter(resolve[index](), sameFamily)
					}
					for _, ip := range addresses {
						destination := netip.AddrPortFrom(ip, uint16(cmp.Or(nodes[index].STUNPort, 3478)))
						probes.Go(func() {
							result, err := n.stun.probe(pending, active.sockets, destination)
							if err != nil {
								if !errors.Is(err, context.Canceled) {
									n.env.Logger.Trace("STUN to DERP ", region.RegionID, " at ", destination, ": ", err)
								}
								return
							}
							replied()
							n.env.Logger.Trace("STUN to DERP ", region.RegionID, " at ", destination, ": mapped to ", result.mapped, " in ", result.latency.Round(time.Microsecond))
							result.region = region.RegionID
							access.Lock()
							results = append(results, result)
							access.Unlock()
						})
					}
				}
			})
		}
	}
	wait.Wait()
	return results
}

func (n *networkSurvey) measureHTTPS(parent context.Context, regions []*derp.Region) map[int]float64 {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var wait sync.WaitGroup
	var access sync.Mutex
	scores := make(map[int]float64)
	for _, region := range regions {
		for _, node := range region.Nodes {
			if node.STUNOnly {
				continue
			}
			wait.Go(func() {
				latency, err := n.derp.Probe(ctx, node)
				if err != nil {
					if parent.Err() == nil {
						n.env.Logger.Trace("HTTPS probe to DERP ", region.RegionID, " at ", node.HostName, ": ", err)
					}
					return
				}
				n.env.Logger.Trace("HTTPS probe to DERP ", region.RegionID, " at ", node.HostName, ": ", latency.Round(time.Microsecond))
				access.Lock()
				scores[region.RegionID] = latency.Seconds()
				access.Unlock()
			})
			break
		}
	}
	wait.Wait()
	return scores
}
