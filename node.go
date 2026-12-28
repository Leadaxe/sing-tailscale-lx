package tailscale

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

var errStartTunnel = E.New("start tunnel")

type logout struct {
	result <-chan error
	done   chan struct{}
	err    error
}

type node struct {
	ctx     context.Context
	active  *activity
	options Options
	runtime StartOptions
	control *controlclient.Session

	state      string
	authURL    string
	logout     *logout
	lockError  error
	view       networkView
	exit       string
	exitStacks engine.ExitStacks

	session     *engine.Session
	nodeKey     key.NodePublic
	discoKey    key.DiscoPrivate
	device      InterfaceConfig
	services    []control.Service
	local       []netip.Prefix
	issuedDERP  *derp.Map
	localDERP   *derp.Map
	client      *Client
	peerAPIPort uint16
	disableIPv6 bool

	retry   <-chan time.Time
	pending controlclient.Event
}

func (n *node) run(c *Client) {
	defer close(c.done)
	defer func() {
		n.waitLogout()
		if c.suspended.Load() {
			n.control.Suspend()
		}
		n.active = nil
		n.leave()
		n.authURL = ""
		n.transition(StateStopped, nil)
		n.runtime.Logger.Debug("closed node")
	}()
	for {
		events, retry := n.control.Events(), n.retry
		var logoutResult <-chan error
		if n.logout != nil {
			// Keep the identity being expired stable until the control server replies.
			events, retry = nil, nil
			logoutResult = n.logout.result
		}
		select {
		case <-n.ctx.Done():
			return
		case request := <-c.changes:
			err := request.ctx.Err()
			if err == nil && request.active.Err() != nil {
				err = ErrSuspended
			}
			if err == nil {
				err = request.apply(n)
			}
			request.result <- err
		case err := <-logoutResult:
			n.finishLogout(err)
		case event := <-events:
			if n.active != nil && n.active.Err() == nil {
				n.control.Apply(event)
				n.handle(event)
			}
		case <-retry:
			if n.active.Err() == nil {
				n.handle(n.pending)
			}
		case <-c.wake:
			if n.active != nil && (n.active.Err() != nil || c.suspended.Load()) {
				n.suspend()
			}
			if n.active == nil && !c.suspended.Load() {
				n.resume()
			}
		case <-c.rebind:
			if n.active == nil || n.active.Err() != nil {
				continue
			}
			if n.state == StateRunning {
				if err := n.rebind(); err != nil {
					n.runtime.Logger.Warn(E.Cause(err, "rebind tunnel"))
				} else {
					n.runtime.Logger.Debug("rebound tunnel to updated network")
				}
			} else if n.pending != nil && n.retry == nil && n.logout == nil {
				n.handle(n.pending)
			}
		}
	}
}

func (n *node) transition(state string, lockError error) {
	if state != n.state {
		switch state {
		case StateNeedsMachineAuth:
			n.runtime.Logger.Info("waiting for device authorization")
		case StateRunning:
			switch n.state {
			case StateNeedsMachineAuth:
				n.runtime.Logger.Info("device authorized")
			case StateNeedsTailnetLock:
				n.runtime.Logger.Info("tailnet lock verified")
			}
		case StateStopped:
			if n.ctx.Err() == nil {
				n.runtime.Logger.Debug("suspended node")
			}
		case StateStarting:
			if n.state == StateStopped {
				n.runtime.Logger.Debug("resuming node")
			} else {
				n.runtime.Logger.Debug("starting node")
			}
		}
	}
	n.state, n.lockError = state, lockError
	n.notify()
}

func (n *node) notify() {
	var session *engine.Session
	if n.state == StateRunning {
		session = n.session
	}
	snapshot := Snapshot{State: n.state, AuthURL: n.authURL, LockError: n.lockError, networkView: n.view, keyRejection: n.control.KeyRejection()}
	if n.authURL != "" {
		snapshot.State = StateNeedsLogin
	}
	n.control.SetHostinfo(n.view.exitID(), n.services, session != nil)
	n.client.publish(snapshot, session, n.active)
}

func (n *node) login() {
	n.pending, n.retry = nil, nil
	n.authURL = ""
	if n.state != StateRunning || n.session == nil {
		n.transition(StateStarting, nil)
	}
	n.control.Login(true)
}

func (n *node) waitLogout() {
	if n.logout != nil {
		n.finishLogout(<-n.logout.result)
	}
}

func (n *node) finishLogout(err error) {
	if err == nil {
		err = n.control.FinishLogout()
		n.leave()
		if n.active.Err() == nil {
			n.login()
		}
	}
	n.logout.err = err
	close(n.logout.done)
	n.logout = nil
}

func (n *node) handle(event controlclient.Event) {
	_, retryingMap := n.pending.(controlclient.MapUpdated)
	n.pending, n.retry = nil, nil
	var err error
	switch update := event.(type) {
	case controlclient.LoginRequired:
		n.authURL = update.URL
		n.notify()
		n.runtime.Logger.Info("waiting for authentication: ", update.URL)
		n.client.browseURL(update.URL)
	case controlclient.Registered:
		if n.session != nil && n.nodeKey != update.NodeKey.Public() {
			n.leave()
		}
		n.authURL = ""
		if !update.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
		} else {
			n.transition(StateStarting, nil)
		}
		err = n.watch(update.NodeKey)
	case controlclient.MapUpdated:
		if !update.Network.Self.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
			return
		}
		err = n.apply(update.Network, n.exit, true)
		if err == nil {
			if retryingMap {
				n.runtime.Logger.Debug("network configuration recovered")
			}
			n.transition(StateRunning, nil)
		}
	case controlclient.KeyExpired, controlclient.AccessRevoked:
		if _, expired := event.(controlclient.KeyExpired); expired {
			n.runtime.Logger.Info("node key expired")
		} else {
			n.runtime.Logger.Info("access to tailnet revoked")
		}
		n.leave()
		n.transition(StateStarting, nil)
	case controlclient.LockFailed:
		if n.lockError == nil || n.lockError.Error() != update.Err.Error() {
			n.runtime.Logger.Error(update.Err)
		}
		n.revoke(StateNeedsTailnetLock, update.Err)
	}
	if err != nil {
		n.runtime.Logger.Error(err)
		n.pending = event
		if n.runtime.UDPDetour != nil || !errors.Is(err, errStartTunnel) {
			n.retry = time.After(5 * time.Second)
		}
	}
}

func (n *node) revoke(state string, err error) {
	n.view = emptyView()
	n.pruneExitStacks(&n.view)
	if n.session != nil {
		n.session.Suspend()
		if clearErr := n.session.Update(engine.Config{}); clearErr != nil {
			n.runtime.Logger.Error(E.Cause(clearErr, "clear unauthorized node"))
		}
	}
	if clearErr := n.configure(InterfaceConfig{}); clearErr != nil {
		n.runtime.Logger.Error(E.Cause(clearErr, "clear interface"))
	}
	n.transition(state, err)
}

func (n *node) apply(network *control.NetworkMap, exit string, online bool) error {
	resume := online && n.state != StateRunning
	if resume {
		n.updateLocalRoutes()
	}
	n.localizeDERP(network)
	next, err := compile(network, preferences{
		acceptRoutes:   n.options.AcceptRoutes,
		advertiseExit:  n.options.AdvertiseExitNode,
		exit:           exit,
		allowLANAccess: n.options.ExitNodeAllowLANAccess,
		advertised:     n.options.AdvertiseRoutes,
		local:          n.local,
		client:         n.client,
	}, &n.view)
	if err != nil {
		return E.Cause(err, "compile network map")
	}
	n.pruneExitStacks(&next.view)
	if online {
		if err = n.session.Update(next.session); err != nil {
			return E.Cause(err, "configure tunnel")
		}
		n.bindExitStacks(&next.view)
		if err = n.configure(next.device); err != nil {
			return E.Cause(err, "configure interface")
		}
		if resume {
			if err = n.session.Resume(); err != nil {
				return E.Cause1(errStartTunnel, err)
			}
			if n.view.Network != nil {
				n.runtime.Logger.Debug("resumed node")
			}
		}
	}
	n.logNetwork(next, exit)
	n.view = next.view
	n.exit = exit
	return nil
}

func (s *networkView) exitID() string {
	if s.ExitNode != nil {
		return s.ExitNode.StableID
	}
	return ""
}
