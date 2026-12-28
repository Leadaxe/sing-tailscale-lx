package tailscale

import (
	"context"
	"maps"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

func (n *node) watch(privateKey key.NodePrivate) error {
	if n.session == nil {
		session, err := engine.New(engine.Options{
			Transport: transport.Options{
				Environment:                n.runtime.Environment,
				Context:                    n.ctx,
				PrivateKey:                 privateKey,
				DiscoKey:                   n.discoKey,
				InboundHeadroom:            n.runtime.InboundHeadroom,
				ListenPort:                 n.options.ListenPort,
				HomeDERP:                   n.options.HomeDERP,
				MTU:                        n.options.MTU,
				RelayServerPort:            n.options.RelayServerPort,
				RelayServerStaticEndpoints: n.options.RelayServerStaticEndpoints,
				AppName:                    n.options.AppName,
				OnNetworkChange: func(info transport.NetworkInfo) {
					n.control.SetNetworkInfo(info.NetInfo, info.Endpoints, info.EndpointTypes)
				},
				ControlStreaming: n.control.Streaming,
			},
			WriteInbound:     n.runtime.WriteInbound,
			NewOutboundQueue: n.runtime.NewOutboundQueue,
		})
		if err != nil {
			return E.Cause(err, "create tunnel")
		}
		session.SetPeerAPIPort(n.peerAPIPort)
		n.nodeKey = privateKey.Public()
		n.session = session
	}
	n.control.Watch(n.view.Network)
	return nil
}

func (n *node) localizeDERP(network *control.NetworkMap) {
	if n.options.CustomDERP == nil && !n.options.DisableControlDERP {
		return
	}
	issued := network.DERPMap
	if n.localDERP != nil && issued == n.localDERP {
		return
	}
	if n.localDERP == nil || issued != n.issuedDERP {
		local := &derp.Map{Regions: make(map[int]*derp.Region)}
		if issued != nil && !n.options.DisableControlDERP {
			maps.Copy(local.Regions, issued.Regions)
			local.HomeParams = issued.HomeParams
		}
		if region := n.options.CustomDERP; region != nil {
			local.Regions[region.RegionID] = region
		}
		n.issuedDERP, n.localDERP = issued, local
	}
	network.DERPMap = n.localDERP
}

func (n *node) resume() {
	ctx, cancel := context.WithCancel(n.ctx)
	n.active = &activity{Context: ctx, cancel: cancel}
	n.transition(StateStarting, nil)
	n.control.Resume(n.active)
}

func (n *node) suspend() {
	n.active.cancel()
	n.pending, n.retry = nil, nil
	if n.session != nil {
		n.session.Suspend()
		n.control.ClearNetworkInfo()
	}
	n.waitLogout()
	n.active = nil
	n.control.Suspend()
	n.authURL = ""
	n.transition(StateStopped, nil)
}

func (n *node) leave() {
	n.pending, n.retry = nil, nil
	n.view = emptyView()
	n.pruneExitStacks(&n.view)
	if n.session != nil {
		if err := n.session.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close tunnel"))
		}
		n.session = nil
		n.control.ClearNetworkInfo()
	}
	if err := n.configure(InterfaceConfig{}); err != nil {
		n.runtime.Logger.Error(E.Cause(err, "clear interface"))
	}
}

func (n *node) configure(config InterfaceConfig) error {
	if n.disableIPv6 {
		config.Addresses = common.Filter(config.Addresses, hasIPv4)
		config.Routes = common.Filter(config.Routes, hasIPv4)
	}
	if n.options.SystemInterface {
		for _, address := range []netip.Addr{MagicDNS4, MagicDNS6} {
			if slices.ContainsFunc(config.Addresses, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() == address.Is4() }) {
				config.Routes = append(slices.Clip(config.Routes), netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	if slices.Equal(n.device.Addresses, config.Addresses) &&
		slices.Equal(n.device.Routes, config.Routes) {
		return nil
	}
	err := n.runtime.Configure(config)
	if err != nil {
		return err
	}
	if !slices.Equal(n.device.Addresses, config.Addresses) {
		err = n.exitStacks.UpdateAddresses(config.Addresses)
		if err != nil {
			return err
		}
	}
	n.device = config
	n.services = nil
	if len(config.Addresses) != 0 {
		n.services = control.PeerAPIServices(config.Addresses, n.peerAPIPort, n.runtime.ExchangePeerDNS != nil)
	}
	return nil
}

func (n *node) rebind() error {
	rebindErr := n.session.Rebind(n.active)
	if !n.updateLocalRoutes() {
		return rebindErr
	}
	if err := n.apply(n.view.Network, n.exit, true); err != nil {
		return E.Errors(rebindErr, E.Cause(err, "update local route exclusions"))
	}
	n.runtime.Logger.Debug("updated local route exclusions")
	n.notify()
	return rebindErr
}

func (n *node) updateLocalRoutes() bool {
	prefixes := transport.LocalPrefixes(n.runtime.InterfaceFinder.Interfaces())
	if slices.Equal(prefixes, n.local) {
		return false
	}
	n.local = prefixes
	return n.options.ExitNodeAllowLANAccess && n.view.ExitNode != nil ||
		slices.ContainsFunc(n.options.AdvertiseRoutes, func(prefix netip.Prefix) bool { return prefix.Bits() == 0 })
}
