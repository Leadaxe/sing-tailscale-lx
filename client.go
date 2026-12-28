package tailscale

import (
	"cmp"
	"context"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const tailscaleVersion = "1.106.3"

const (
	DefaultMTU          = tunnel.DefaultMTU
	PacketFrontHeadroom = transport.PacketFrontHeadroom
	PacketRearHeadroom  = transport.PacketRearHeadroom
)

type Environment = transport.Environment

type Stats = tunnel.Stats

type Options struct {
	Hostname                   string
	AppName                    string
	Version                    string
	SystemInterface            bool
	AdvertiseRoutes            []netip.Prefix
	AdvertiseExitNode          bool
	AdvertiseTags              []string
	StateDirectory             string
	ControlURL                 string
	AuthKey                    string
	Ephemeral                  bool
	AcceptRoutes               bool
	ExitNode                   string
	ExitNodeAllowLANAccess     bool
	ListenPort                 uint16
	HomeDERP                   int
	CustomDERP                 *derp.Region
	DisableControlDERP         bool
	RelayServerPort            *uint16
	RelayServerStaticEndpoints []netip.AddrPort
	MTU                        uint32
}

type StartOptions struct {
	Environment
	ControlDialer    N.Dialer
	PeerDialer       N.Dialer
	InboundHeadroom  int
	SSHHostKeys      []string
	ExchangePeerDNS  func(ctx context.Context, source netip.AddrPort, query *dns.Msg) (*dns.Msg, error)
	ExchangeMagicDNS func(ctx context.Context, query *dns.Msg) (*dns.Msg, error)
	OnBrowseURL      func(url string)
	Configure        func(InterfaceConfig) error
	WriteInbound     func([]*buf.Buffer) error
	NewOutboundQueue func(func([]*buf.Buffer)) *tun.OutboundQueue
	NewExitNodeStack func(addresses []netip.Prefix, write func([]*buf.Buffer)) (ExitNodeStack, error)
}

type Client struct {
	options     Options
	c2n         *http.ServeMux
	peerAPI     *peerAPIServer
	control     *controlclient.Session
	runtime     StartOptions
	cancel      context.CancelFunc
	unwatch     func()
	done        chan struct{}
	current     atomic.Pointer[publication]
	changed     chan struct{}
	changes     chan change
	rebind      chan struct{}
	suspended   atomic.Bool
	wake        chan struct{}
	peerAPIPort uint16
	magicDNS    *magicDNSServer
}

type activity struct {
	context.Context
	cancel context.CancelFunc
}

type publication struct {
	active   *activity
	snapshot *Snapshot
	session  *engine.Session
}

type change struct {
	active *activity
	ctx    context.Context
	apply  func(*node) error
	result chan error
}

func NewClient(options Options) *Client {
	options.ControlURL = cmp.Or(options.ControlURL, controlclient.DefaultServerURL)
	if options.Hostname == "" {
		hostname, _ := os.Hostname()
		options.Hostname = cmp.Or(strings.TrimSpace(hostname), options.AppName)
	}
	if options.AdvertiseExitNode {
		options.AdvertiseRoutes = append(slices.Clip(options.AdvertiseRoutes), netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	c := &Client{
		options:     options,
		c2n:         controlclient.NewC2N(),
		done:        make(chan struct{}),
		changes:     make(chan change),
		rebind:      make(chan struct{}, 1),
		wake:        make(chan struct{}, 1),
		peerAPIPort: uint16(32768 + rand.N(61000-32768)),
	}
	c.peerAPI = newPeerAPIServer(c)
	c.publish(Snapshot{State: StateNoState, networkView: emptyView()}, nil, nil)
	return c
}

func (c *Client) HandleC2N(pattern string, handler http.Handler) {
	c.c2n.Handle(pattern, handler)
}

func (c *Client) Start(ctx context.Context, options StartOptions) error {
	switch {
	case options.InterfaceFinder == nil:
		return E.New("missing interface finder")
	case options.Lookup == nil:
		return E.New("missing DNS lookup")
	case options.Configure == nil:
		return E.New("missing interface configurator")
	case options.WriteInbound == nil || options.NewOutboundQueue == nil:
		return E.New("missing packet writer")
	case options.ControlDialer == nil || options.PeerDialer == nil || options.DERPDialer == nil || options.DirectDialer == nil:
		return E.New("missing dialer")
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	ctx, cancel := context.WithCancel(ctx)
	disco := key.NewDisco()
	session, err := controlclient.NewSession(ctx, controlclient.SessionOptions{
		ServerURL:      c.options.ControlURL,
		StateDirectory: c.options.StateDirectory,
		AuthKey:        c.options.AuthKey,
		Ephemeral:      c.options.Ephemeral,
		DiscoKey:       disco.Public(),
		Hostinfo: control.Hostinfo{
			Hostname:        c.options.Hostname,
			OS:              hostOS,
			GoArch:          runtime.GOARCH,
			GoVersion:       runtime.Version(),
			IPNVersion:      c.ipnVersion(),
			Userspace:       !c.options.SystemInterface,
			UserspaceRouter: true,
			NoLogsNoSupport: true,
			RequestTags:     c.options.AdvertiseTags,
			RoutableIPs:     c.options.AdvertiseRoutes,
			PeerRelay:       c.options.RelayServerPort != nil,
			SSHHostKeys:     options.SSHHostKeys,
		},
		Logger:      options.Logger,
		Dialer:      options.ControlDialer,
		TLSConfig:   options.TLSConfig,
		OnBrowseURL: c.browseURL,
		Ping:        c.controlPing,
		C2N:         c.c2n,
	})
	if err != nil {
		cancel()
		return err
	}
	c.cancel = cancel
	c.control = session
	c.runtime = options
	c.runtime.PeerDialer = &activeDialer{client: c, dialer: options.PeerDialer}
	c.magicDNS = &magicDNSServer{ctx: ctx, client: c}
	c.peerAPI.start(ctx)
	c.unwatch = options.WatchInterfaces(c.Rebind)
	n := &node{
		ctx:         ctx,
		options:     c.options,
		runtime:     options,
		control:     session,
		discoKey:    disco,
		view:        emptyView(),
		exit:        c.options.ExitNode,
		exitStacks:  engine.ExitStacks{New: options.NewExitNodeStack},
		client:      c,
		peerAPIPort: c.peerAPIPort,
		disableIPv6: c.options.SystemInterface && !systemIPv6Available(),
	}
	if c.suspended.Load() {
		n.transition(StateStopped, nil)
	} else {
		n.resume()
	}
	go n.run(c)
	return nil
}

func (c *Client) ipnVersion() string {
	return tailscaleVersion + "-0-(" + c.options.AppName + " " + c.options.Version + ")"
}

func (c *Client) browseURL(url string) {
	if c.runtime.OnBrowseURL != nil && c.Snapshot().State != StateStopped {
		c.runtime.OnBrowseURL(url)
	}
}

func (c *Client) Close() error {
	if c.control == nil {
		return nil
	}
	c.unwatch()
	c.cancel()
	<-c.done
	return E.Errors(c.peerAPI.close(), c.control.Close())
}

func (c *Client) Snapshot() *Snapshot {
	return c.state().snapshot
}

func (c *Client) state() *publication {
	current := c.current.Load()
	if current.active != nil && (c.suspended.Load() || current.active.Err() != nil) {
		return &publication{snapshot: &Snapshot{
			State:       StateStopped,
			Changed:     current.snapshot.Changed,
			networkView: current.snapshot.networkView,
		}}
	}
	return current
}

func (c *Client) publish(next Snapshot, session *engine.Session, active *activity) {
	previous := c.changed
	c.changed = make(chan struct{})
	next.Changed = c.changed
	next.Online = session != nil
	c.current.Store(&publication{snapshot: &next, session: session, active: active})
	if previous != nil {
		close(previous)
	}
}

func (c *Client) activity() (*activity, error) {
	current := c.state()
	if current.snapshot.State == StateNoState {
		return nil, ErrNotReady
	}
	if current.active == nil {
		return nil, ErrSuspended
	}
	return current.active, nil
}

func (c *Client) activeContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	active, err := c.activity()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(active, cancel)
	return ctx, func() {
		stop()
		cancel()
	}, nil
}

func (c *Client) change(ctx context.Context, apply func(*node) error) error {
	active, err := c.activity()
	if err != nil {
		return err
	}
	request := change{ctx: ctx, active: active, apply: apply, result: make(chan error, 1)}
	select {
	case <-c.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case <-active.Done():
		return ErrSuspended
	case c.changes <- request:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-request.result:
		return err
	}
}

func (c *Client) SetExitNode(ctx context.Context, stableID string) error {
	return c.change(ctx, func(n *node) error {
		if n.view.Network == nil {
			return ErrNotReady
		}
		if stableID != "" {
			if n.view.advertisesExit {
				return E.New("cannot advertise and use an exit node at the same time")
			}
			peer := n.view.peersByID[stableID]
			if peer == nil {
				return E.New("peer not found: ", stableID)
			}
			if !peer.ExitNodeOption() {
				return E.New("peer does not offer exit node: ", stableID)
			}
		}
		if err := n.apply(n.view.Network, stableID, n.state == StateRunning); err != nil {
			return err
		}
		n.notify()
		return nil
	})
}

func (c *Client) Reauthenticate(ctx context.Context) error {
	return c.change(ctx, func(n *node) error {
		if n.logout != nil {
			return E.New("logout in progress")
		}
		n.login()
		return nil
	})
}

func (c *Client) Logout(ctx context.Context) error {
	var pending *logout
	err := c.change(ctx, func(n *node) error {
		if n.logout == nil {
			n.logout = &logout{result: n.control.StartLogout(ctx), done: make(chan struct{})}
		}
		pending = n.logout
		return nil
	})
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-pending.done:
		return pending.err
	}
}

func (c *Client) CertificateDomains() []string {
	network := c.Snapshot().Network
	if network == nil || network.DNS == nil {
		return nil
	}
	return network.DNS.CertDomains
}

func (c *Client) SetDNS(ctx context.Context, name, value string) error {
	if !c.Snapshot().Online {
		return ErrNotReady
	}
	ctx, cancel, err := c.activeContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	return c.control.SetDNS(ctx, name, value)
}

func (c *Client) SSHAction(ctx context.Context, url string) (*control.SSHAction, error) {
	ctx, cancel, err := c.activeContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return c.control.Client.SSHAction(ctx, url)
}

func (c *Client) ReportSSHEvent(ctx context.Context, url string, event control.SSHEvent) error {
	ctx, cancel, err := c.activeContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	return c.control.Client.ReportSSHEvent(ctx, url, event)
}

func (c *Client) PeerDialer() N.Dialer {
	return c.runtime.PeerDialer
}

type activeDialer struct {
	client *Client
	dialer N.Dialer
}

func (d *activeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, cancel, err := d.client.activeContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return d.dialer.DialContext(ctx, network, destination)
}

func (d *activeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, cancel, err := d.client.activeContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return d.dialer.ListenPacket(ctx, destination)
}

func (c *Client) HasNodeKey(publicKey key.NodePublic) bool {
	return c.Snapshot().HasNodeKey(publicKey)
}

func (c *Client) Rebind() {
	select {
	case c.rebind <- struct{}{}:
	default:
	}
}

func (c *Client) SetSuspended(suspended bool) {
	if c.suspended.Swap(suspended) == suspended {
		return
	}
	if suspended {
		if active := c.current.Load().active; active != nil {
			active.cancel()
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

var (
	ErrNotReady  = E.New("Tailscale is not ready yet")
	ErrSuspended = E.Cause(context.Canceled, "Tailscale endpoint suspended")
)

func (c *Client) WaitReady(ctx context.Context) error {
	var active *activity
	for {
		current := c.state()
		if c.suspended.Load() || active != nil && active != current.active {
			return ErrSuspended
		}
		if current.snapshot.Online {
			return nil
		}
		active = current.active
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return net.ErrClosed
		case <-current.snapshot.Changed:
		}
	}
}

func (c *Client) OutboundQueue(destination netip.Addr) *tun.OutboundQueue {
	session := c.state().session
	if session == nil {
		return nil
	}
	return session.OutboundQueue(destination)
}

func (c *Client) WriteBuffers(packets []*buf.Buffer) {
	session := c.state().session
	if session == nil {
		buf.ReleaseMulti(packets)
		return
	}
	session.WriteBuffers(packets)
}

func (c *Client) WritePackets(packets [][]byte) {
	session := c.state().session
	if session == nil {
		return
	}
	session.WritePackets(packets)
}

func (c *Client) Stats(publicKey key.NodePublic) Stats {
	session := c.state().session
	if session == nil {
		return Stats{}
	}
	return session.Stats(publicKey)
}
