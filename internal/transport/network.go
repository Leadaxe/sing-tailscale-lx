package transport

import (
	"cmp"
	"context"
	"iter"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing/common"
	C "github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/portmap"
)

type NetworkInfo struct {
	control.NetInfo
	Endpoints     []netip.AddrPort
	EndpointTypes []int
	homeMeasured  bool
}

type networkSample struct {
	local   []C.Interface
	servers [2]netip.AddrPort
}

const (
	endpointLocal         = 1
	endpointSTUN          = 2
	endpointMapped        = 3
	endpointSTUNLocalPort = 4
)

func (i *NetworkInfo) add(address netip.AddrPort, kind int) {
	if !address.IsValid() || address.Port() == 0 || slices.Contains(i.Endpoints, address) {
		return
	}
	i.Endpoints = append(i.Endpoints, address)
	i.EndpointTypes = append(i.EndpointTypes, kind)
}

func (i *NetworkInfo) capabilitiesChanged(previous *NetworkInfo) bool {
	return i.WorkingUDP != previous.WorkingUDP ||
		i.WorkingIPv6 != previous.WorkingIPv6 ||
		i.MappingVariesByDestIP != previous.MappingVariesByDestIP ||
		i.PCP != previous.PCP || i.PMP != previous.PMP || i.UPnP != previous.UPnP
}

const (
	surveyHistoryLifetime = 5 * time.Minute
	maxMeasuredEndpoints  = 6
	derpActivityLifetime  = 8 * time.Second
	minHomeImprovement    = 0.01
)

type surveyHistory struct {
	latencies []latencySample
	endpoints []endpointSample
}

type latencySample struct {
	time    time.Time
	regions map[int]float64
}

type endpointSample struct {
	address  netip.AddrPort
	kind     int
	lastSeen time.Time
}

func (h *surveyHistory) bestLatencies() map[int]float64 {
	h.latencies = slices.DeleteFunc(h.latencies, func(sample latencySample) bool {
		return time.Since(sample.time) > surveyHistoryLifetime
	})
	best := make(map[int]float64)
	for _, sample := range h.latencies {
		for id, latency := range sample.regions {
			if current, loaded := best[id]; !loaded || latency < current {
				best[id] = latency
			}
		}
	}
	return best
}

func (h *surveyHistory) retainEndpoints(info *NetworkInfo) {
	now := time.Now()
	for i, address := range info.Endpoints {
		sample := endpointSample{address: address, kind: info.EndpointTypes[i], lastSeen: now}
		index := slices.IndexFunc(h.endpoints, func(previous endpointSample) bool { return previous.address == address })
		if index == -1 {
			h.endpoints = append(h.endpoints, sample)
		} else {
			h.endpoints[index] = sample
		}
	}
	h.endpoints = slices.DeleteFunc(h.endpoints, func(sample endpointSample) bool {
		return now.Sub(sample.lastSeen) > surveyHistoryLifetime
	})
	for len(h.endpoints) > maxMeasuredEndpoints {
		oldest := slices.MinFunc(h.endpoints, func(a, b endpointSample) int { return a.lastSeen.Compare(b.lastSeen) })
		h.endpoints = slices.DeleteFunc(h.endpoints, func(sample endpointSample) bool { return sample == oldest })
	}
	info.Endpoints = common.Map(h.endpoints, func(sample endpointSample) netip.AddrPort { return sample.address })
	info.EndpointTypes = common.Map(h.endpoints, func(sample endpointSample) int { return sample.kind })
}

type localNetwork struct {
	mtu        int
	interfaces []C.Interface
	endpoints  []netip.AddrPort
}

func (env Environment) peerInterfaces() []C.Interface {
	if env.UDPDetour != nil {
		return nil
	}
	interfaces := cmp.Or(env.PeerInterfaceFinder, env.InterfaceFinder).Interfaces()
	if env.BindInterface != "" {
		return common.Filter(interfaces, func(iif C.Interface) bool { return iif.Name == env.BindInterface })
	}
	if env.PeerInterfaceMonitor != nil {
		excluded := env.PeerInterfaceMonitor.MyInterfaces()
		if len(excluded) > 0 {
			return common.Filter(interfaces, func(iif C.Interface) bool { return !slices.Contains(excluded, iif.Name) })
		}
	}
	return interfaces
}

func localAddresses(interfaces []C.Interface) iter.Seq2[*C.Interface, netip.Prefix] {
	return func(yield func(*C.Interface, netip.Prefix) bool) {
		for i := range interfaces {
			iface := &interfaces[i]
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			for _, prefix := range iface.Addresses {
				ip := prefix.Addr()
				if !ip.IsGlobalUnicast() || tsaddr.IPv4.Contains(ip) || tsaddr.IPv6.Contains(ip) {
					continue
				}
				if !yield(iface, prefix) {
					return
				}
			}
		}
	}
}

func LocalPrefixes(interfaces []C.Interface) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, prefix := range localAddresses(interfaces) {
		prefixes = append(prefixes, prefix)
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	return slices.Compact(prefixes)
}

func readLocalNetwork(interfaces []C.Interface) localNetwork {
	local := localNetwork{interfaces: interfaces}
	for iface := range localAddresses(interfaces) {
		if iface.Flags&net.FlagPointToPoint == 0 {
			local.mtu = max(local.mtu, iface.MTU)
		}
	}
	return local
}

type networkSurvey struct {
	env      Environment
	home     int
	derp     *derp.Client
	stun     stunClient
	onChange func(NetworkInfo)
	online   func() bool
	onSurvey func(networkSample)
	local    atomic.Pointer[NetworkInfo]
	refresh  chan struct{}
	access   sync.Mutex
	regions  *derp.Map
	active   *binding
	gateway  mappingConfig
	measured NetworkInfo
	mapping  portmap.Mapping
}

func newNetworkSurvey(env Environment, client *derp.Client, onChange func(NetworkInfo), online func() bool) *networkSurvey {
	n := &networkSurvey{
		env:      env,
		derp:     client,
		stun:     newSTUNClient(),
		onChange: onChange,
		online:   online,
		refresh:  make(chan struct{}, 1),
		gateway:  mappingConfig{DisableUPnP: true},
	}
	n.local.Store(&NetworkInfo{})
	return n
}

func (n *networkSurvey) update(regions *derp.Map, disableUPnP bool) {
	n.access.Lock()
	defer n.access.Unlock()
	if n.regions == regions && n.gateway.DisableUPnP == disableUPnP {
		return
	}
	if n.gateway.DisableUPnP != disableUPnP {
		n.gateway.DisableUPnP = disableUPnP
		n.mapping = portmap.Mapping{}
	}
	n.regions = regions
	if n.home != 0 && (regions == nil || regions.Regions[n.home] == nil) {
		n.env.Logger.Warn("DERP region ", n.home, " not found")
	}
	home := n.selectHome(regions, &n.measured, nil, nil)
	n.measured.homeMeasured = n.measured.homeMeasured && home == n.measured.PreferredDERP
	n.measured.PreferredDERP = home
	n.derp.Update(regions, home)
	n.snapshot()
	n.schedule()
}

func (n *networkSurvey) rebind(active *binding) {
	gateway, err := n.env.mappingConfig(active)
	if err != nil {
		n.env.Logger.Debug(E.Cause(err, "skip port mapping"))
	}
	n.access.Lock()
	gateway.DisableUPnP = n.gateway.DisableUPnP
	if gateway != n.gateway {
		n.mapping = portmap.Mapping{}
		n.gateway = gateway
	}
	rebound := n.active != nil
	n.active = active
	n.measured.Endpoints = nil
	n.measured.EndpointTypes = nil
	n.snapshot()
	n.access.Unlock()
	if rebound {
		n.derp.CheckConnections()
	}
	n.schedule()
}

func (n *networkSurvey) schedule() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

func (n *networkSurvey) run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var fullSurvey time.Time
	var mapper portMapper
	defer func() {
		mapper.close()
		n.access.Lock()
		n.active = nil
		n.mapping = portmap.Mapping{}
		n.access.Unlock()
	}()
	var reported NetworkInfo
	notify := func() {
		info := n.local.Load()
		capabilitiesChanged := info.capabilitiesChanged(&reported)
		endpointsChanged := !slices.Equal(info.Endpoints, reported.Endpoints) || !slices.Equal(info.EndpointTypes, reported.EndpointTypes)
		if capabilitiesChanged || info.DERPLatency != nil && reported.DERPLatency == nil {
			n.env.Logger.Debug("network: UDP=", info.WorkingUDP, " IPv6=", info.WorkingIPv6, " mapping varies by destination=", info.MappingVariesByDestIP, " PCP=", info.PCP, " PMP=", info.PMP, " UPnP=", info.UPnP)
		}
		if endpointsChanged {
			n.env.Logger.Trace("local endpoints: [", strings.Join(common.Map(info.Endpoints, netip.AddrPort.String), " "), "]")
		}
		if capabilitiesChanged || endpointsChanged || info.PreferredDERP != reported.PreferredDERP {
			n.onChange(*info)
		}
		reported = *info
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-mapper.updates:
			n.access.Lock()
			if mapper.config == n.gateway {
				n.mapping = mapper.client.Mapping()
				n.snapshot()
			}
			n.access.Unlock()
			notify()
			continue
		case <-n.refresh:
			fullSurvey = time.Time{}
		case <-ticker.C:
		}
		n.access.Lock()
		active, regions, gateway, previous := n.active, n.regions, n.gateway, n.measured
		n.access.Unlock()
		if active == nil || active.ctx.Err() != nil {
			continue
		}
		mapper.update(ctx, n.env, gateway)
		notify()
		recent := active.history.bestLatencies()
		measureAll := time.Since(fullSurvey) >= 10*time.Minute || n.home == 0 && len(recent) == 0
		report, servers := n.survey(active, regions, &previous, recent, measureAll)
		n.access.Lock()
		if active.ctx.Err() != nil || regions != n.regions {
			n.access.Unlock()
			continue
		}
		n.measured = report
		n.derp.Update(regions, report.PreferredDERP)
		n.snapshot()
		n.access.Unlock()
		if measureAll && (report.WorkingUDP || report.PreferredDERP != 0) {
			fullSurvey = time.Now()
		}
		if n.onSurvey != nil {
			n.onSurvey(networkSample{local: active.local.interfaces, servers: servers})
		}
		notify()
	}
}

func (n *networkSurvey) snapshot() {
	if n.active == nil {
		return
	}
	info := NetworkInfo{NetInfo: n.measured.NetInfo}
	if mapping := n.mapping; mapping.Address.IsValid() {
		info.HavePortMap = true
		info.PCP = mapping.Protocol == portmap.PCP
		info.PMP = mapping.Protocol == portmap.PMP
		info.UPnP = mapping.Protocol == portmap.UPnP
		info.add(mapping.Address, endpointMapped)
	}
	for i, address := range n.measured.Endpoints {
		info.add(address, n.measured.EndpointTypes[i])
	}
	for _, address := range n.active.local.endpoints {
		info.add(address, endpointLocal)
	}
	n.local.Store(&info)
}

type measurement struct {
	region  int
	latency time.Duration
	server  netip.AddrPort
	mapped  netip.AddrPort
}

func (n *networkSurvey) survey(active *binding, regions *derp.Map, previous *NetworkInfo, recent map[int]float64, measureAll bool) (NetworkInfo, [2]netip.AddrPort) {
	info := NetworkInfo{NetInfo: control.NetInfo{DERPLatency: make(map[string]float64)}}
	candidates := regionsToMeasure(regions, previous.PreferredDERP, recent, measureAll)
	n.env.Logger.Trace("probing ", len(candidates), " DERP regions (full survey=", measureAll, ")")
	results := n.measureSTUN(active, candidates, previous.PreferredDERP, recent, measureAll)
	scores := make(map[int]float64)
	var inet4, inet6 measurement
	for _, result := range results {
		if scores[result.region] == 0 || result.latency.Seconds() < scores[result.region] {
			scores[result.region] = result.latency.Seconds()
		}
		name := strconv.Itoa(result.region)
		if result.mapped.Addr().Is4() {
			name += "-v4"
			if !info.MappingVariesByDestIP && inet4.mapped.IsValid() && inet4.server.Addr() != result.server.Addr() && inet4.mapped != result.mapped {
				n.env.Logger.Trace("different IPv4 mappings: ", inet4.server, " reported ", inet4.mapped, ", ", result.server, " reported ", result.mapped)
				info.MappingVariesByDestIP = true
			}
			if !inet4.mapped.IsValid() || result.latency < inet4.latency {
				inet4 = result
			}
		} else {
			name += "-v6"
			if !inet6.mapped.IsValid() || result.latency < inet6.latency {
				inet6 = result
			}
		}
		if current, loaded := info.DERPLatency[name]; !loaded || result.latency.Seconds() < current {
			info.DERPLatency[name] = result.latency.Seconds()
		}
	}
	info.WorkingUDP = len(results) != 0
	info.WorkingIPv6 = inet6.mapped.IsValid()
	if !info.WorkingUDP && len(candidates) > 1 && n.home == 0 {
		n.env.Logger.Trace("no STUN responses, measuring DERP latency over HTTPS")
		scores = n.measureHTTPS(active.ctx, candidates)
	}
	info.PreferredDERP, info.homeMeasured = previous.PreferredDERP, previous.homeMeasured
	if regions != nil && active.ctx.Err() == nil {
		if len(scores) != 0 {
			active.history.latencies = append(active.history.latencies, latencySample{time: time.Now(), regions: scores})
		}
		info.PreferredDERP = n.selectHome(regions, previous, scores, active.history.bestLatencies())
		info.homeMeasured = scores[info.PreferredDERP] != 0 || previous.homeMeasured && info.PreferredDERP == previous.PreferredDERP
		if n.home == 0 && (info.PreferredDERP != previous.PreferredDERP || previous.DERPLatency == nil || info.WorkingUDP != previous.WorkingUDP) {
			if latency, ok := scores[info.PreferredDERP]; ok {
				method := "STUN"
				if !info.WorkingUDP {
					method = "HTTPS"
				}
				n.env.Logger.Debug("using DERP ", info.PreferredDERP, " as home (", method, " RTT ", time.Duration(latency*float64(time.Second)).Round(time.Microsecond), ")")
			} else if info.PreferredDERP != 0 {
				n.env.Logger.Debug("using DERP ", info.PreferredDERP, " as home without a latency sample")
			}
		}
	}
	info.add(inet4.mapped, endpointSTUN)
	info.add(inet6.mapped, endpointSTUN)
	if port := active.sockets[0].LocalPort(); info.MappingVariesByDestIP && port != 0 {
		info.add(netip.AddrPortFrom(inet4.mapped.Addr(), port), endpointSTUNLocalPort)
	}
	active.history.retainEndpoints(&info)
	return info, [2]netip.AddrPort{inet4.server, inet6.server}
}

func regionsToMeasure(regions *derp.Map, home int, recent map[int]float64, all bool) []*derp.Region {
	if regions == nil {
		return nil
	}
	var candidates []*derp.Region
	for _, region := range regions.Regions {
		if !region.NoMeasureNoHome && len(region.Nodes) != 0 {
			candidates = append(candidates, region)
		}
	}
	if all || len(candidates) <= 3 {
		return candidates
	}
	latency := func(region *derp.Region) float64 {
		if region.RegionID == home {
			return 0
		}
		return cmp.Or(recent[region.RegionID], math.MaxFloat64)
	}
	slices.SortFunc(candidates, func(a, b *derp.Region) int {
		return cmp.Compare(latency(a), latency(b))
	})
	return candidates[:3]
}

func (n *networkSurvey) selectHome(regions *derp.Map, previous *NetworkInfo, latencies, recent map[int]float64) int {
	if regions == nil {
		return 0
	}
	if n.home != 0 {
		if regions.Regions[n.home] == nil {
			return 0
		}
		return n.home
	}
	current := previous.PreferredDERP
	var home, fallback int
	var currentLatency float64
	best := math.MaxFloat64
	online := n.online == nil || n.online()
	for id, region := range regions.Regions {
		if region.NoMeasureNoHome || region.Avoid || !common.Any(region.Nodes, func(node *derp.Node) bool { return !node.STUNOnly }) {
			continue
		}
		if id == current && !online {
			return current
		}
		if fallback == 0 || id == current || fallback != current && id < fallback {
			fallback = id
		}
		latency, measured := latencies[id]
		if !measured {
			continue
		}
		weight := 1.0
		if params := regions.HomeParams; params != nil && params.RegionScore[id] > 0 {
			weight = params.RegionScore[id]
			n.env.Logger.Trace("DERP ", id, " latency weight: ", weight)
		}
		if id == current {
			currentLatency = latency * weight
		}
		if score := recent[id] * weight; score < best {
			home, best = id, score
		}
	}
	if home == 0 || home == current || fallback != current || !previous.homeMeasured {
		return cmp.Or(home, fallback)
	}
	if currentLatency == 0 {
		if time.Since(n.derp.LastReceived(current)) >= derpActivityLifetime {
			return home
		}
	} else if currentLatency-best >= minHomeImprovement && best <= currentLatency*2/3 {
		return home
	}
	n.env.Logger.Trace("keeping home DERP ", current, " over ", home)
	return current
}
