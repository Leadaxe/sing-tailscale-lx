package transport

import (
	"context"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/portmap"
)

type mappingConfig struct {
	portmap.Route
	DisableUPnP bool
}

func (env Environment) mappingConfig(active *binding) (mappingConfig, error) {
	socket := active.sockets[0]
	if env.UDPDetour != nil || socket == nil || env.GatewayAddresses == nil {
		return mappingConfig{}, E.New("no IPv4 listener")
	}
	var preferred *control.Interface
	if env.PeerInterfaceMonitor != nil {
		preferred = env.PeerInterfaceMonitor.DefaultInterface()
	}
	route, err := portmap.SelectGateway(active.ctx, socket.LocalInterfaces(active.local.interfaces), preferred, socket.LocalPort(), env.GatewayAddresses)
	return mappingConfig{Route: route}, err
}

type portMapper struct {
	config  mappingConfig
	client  *portmap.Client
	updates <-chan struct{}
}

func (m *portMapper) update(ctx context.Context, env Environment, config mappingConfig) {
	if m.config == config {
		return
	}
	m.close()
	if !config.Local.IsValid() {
		return
	}
	client := portmap.NewClient(portmap.Options{
		Context:     ctx,
		Logger:      env.Logger,
		Local:       config.Local,
		Gateway:     config.Gateway,
		Dialer:      env.BindDialer(config.InterfaceName, config.InterfaceIndex, config.Local.Addr()),
		Description: "sing-box",
		DisableUPnP: config.DisableUPnP,
		Multicast:   true,
	})
	err := client.Start()
	if err != nil {
		env.Logger.Debug("start port mapper: ", err)
		return
	}
	m.config = config
	m.client = client
	m.updates = client.Changes()
}

func (m *portMapper) close() {
	if m.client != nil {
		m.client.Close()
		*m = portMapper{}
	}
}
