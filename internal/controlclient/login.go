package controlclient

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *Session) register(ctx context.Context, renew bool, authKey string) {
	privateKey := s.profile.NodeKey()
	request := RegisterRequest{
		AuthKey:   authKey,
		Hostinfo:  &s.Client.options.Hostinfo,
		Ephemeral: s.Client.options.Ephemeral,
	}
	if privateKey.IsZero() || renew {
		if !privateKey.IsZero() {
			request.OldNodeKey = privateKey.Public()
		}
		privateKey = key.NewNode()
	}
	request.NodeKey = privateKey.Public()
	log := s.Client.options.Logger
	log.DebugContext(ctx, "registering node with ", s.Client.server.Host)
	var retry backoff
	var rotated bool
	for ctx.Err() == nil {
		response, err := s.Client.Register(ctx, request)
		if err == nil && len(response.NodeKeySignature) != 0 {
			if !rotated {
				rotated = true
				if request.OldNodeKey.IsZero() && !s.profile.NodeKey().IsZero() && request.Followup == "" {
					request.OldNodeKey = request.NodeKey
					privateKey = key.NewNode()
					request.NodeKey = privateKey.Public()
				}
				if !request.OldNodeKey.IsZero() {
					log.TraceContext(ctx, "sign node key rotation with Tailnet Lock")
					request.NodeKeySignature, err = s.Client.options.TailnetLock.Rotate(request.NodeKey, response.NodeKeySignature)
					if err != nil {
						log.WarnContext(ctx, E.Cause(err, "rotate node signature"))
					}
				}
				continue
			}
			if response.AuthURL == "" {
				err = E.New("node rotation signature rejected")
				request.NodeKeySignature = nil
				rotated = false
			}
		}
		if err == nil && response.NodeKeyExpired && !request.OldNodeKey.IsZero() && request.Followup == "" {
			err = E.New("new node key reported as expired")
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if request.AuthKey != "" && errors.Is(err, errRejected) {
				log.WarnContext(ctx, E.Cause(err, "authenticate with auth key"))
				s.keyRejection.set(err) // lx
				request.AuthKey = ""
				continue
			}
			if retry == 0 {
				log.WarnContext(ctx, E.Cause(err, "register Tailscale node"))
			}
			if !retry.wait(ctx, log, "node registration", err) {
				return
			}
			continue
		}
		switch {
		case response.NodeKeyExpired:
			if !sendEvent(ctx, s.events, KeyExpired{}) {
				return
			}
			request.OldNodeKey = request.NodeKey
			privateKey = key.NewNode()
			request.NodeKey = privateKey.Public()
			request.Followup = ""
			request.NodeKeySignature = nil
			rotated = false
		case response.AuthURL != "":
			if request.Followup != response.AuthURL && !sendEvent(ctx, s.events, LoginRequired{URL: response.AuthURL}) {
				return
			}
			request.Followup = response.AuthURL
			request.AuthKey = ""
			request.NodeKeySignature = nil
			rotated = false
			retry = 0
		default:
			if response.MachineAuthorized {
				log.InfoContext(ctx, "logged in to ", s.Client.server.Host)
			}
			s.keyRejection.clear() // lx
			user := response.Login
			user.ID = response.User.ID
			sendEvent(ctx, s.events, Registered{NodeKey: privateKey, MachineAuthorized: response.MachineAuthorized, user: user})
			return
		}
	}
}

func (s *Session) expire(ctx context.Context) error {
	privateKey := s.profile.NodeKey()
	if privateKey.IsZero() {
		return nil
	}
	_, err := s.Client.Register(ctx, RegisterRequest{
		Hostinfo:  &s.Client.options.Hostinfo,
		NodeKey:   privateKey.Public(),
		Ephemeral: s.Client.options.Ephemeral,
		Expiry:    time.Unix(1, 0),
	})
	return err
}

func (s *Session) StartLogout(ctx context.Context) <-chan error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	result := make(chan error, 1)
	go func() {
		defer cancel()
		defer stop()
		result <- s.expire(ctx)
	}()
	return result
}

func (s *Session) FinishLogout() error {
	s.stopWorkers()
	s.registered = nil
	s.authKey = ""
	if err := s.profile.Logout(); err != nil {
		return E.Cause(err, "clear node identity")
	}
	return nil
}
