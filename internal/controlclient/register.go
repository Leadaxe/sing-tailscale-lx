package controlclient

import (
	"context"
	"net/http"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

var errRejected = E.New("registration rejected")

type RegisterRequest struct {
	NodeKey          key.NodePublic
	OldNodeKey       key.NodePublic `json:",omitzero"`
	AuthKey          string         `json:"-"`
	Expiry           time.Time      `json:",omitzero"`
	Followup         string         `json:",omitempty"`
	Hostinfo         *control.Hostinfo
	Ephemeral        bool   `json:",omitempty"`
	NodeKeySignature []byte `json:",omitempty"`
}

type RegisterResponse struct {
	User              struct{ ID int64 }
	Login             control.UserProfile
	NodeKeyExpired    bool
	MachineAuthorized bool
	AuthURL           string
	NodeKeySignature  []byte
}

func (c *Client) Register(ctx context.Context, request RegisterRequest) (*RegisterResponse, error) {
	type authentication struct {
		AuthKey string
	}
	authKey, signature, err := c.options.TailnetLock.SignAuthKey(request.AuthKey, request.NodeKey)
	if err != nil {
		return nil, err
	}
	if len(request.NodeKeySignature) == 0 {
		request.NodeKeySignature = signature
	}
	registration := struct {
		RegisterRequest
		Version int
		Auth    *authentication `json:",omitempty"`
		NLKey   string
	}{
		RegisterRequest: request,
		Version:         control.CapabilityVersion,
		NLKey:           c.options.TailnetLock.PublicKey(),
	}
	if authKey != "" {
		registration.Auth = &authentication{AuthKey: authKey}
	}
	switch {
	case !request.Expiry.IsZero():
		c.options.Logger.TraceContext(ctx, "expire node registration")
	case request.Followup != "":
		c.options.Logger.TraceContext(ctx, "check pending node authentication")
	case !request.OldNodeKey.IsZero():
		c.options.Logger.TraceContext(ctx, "request node key rotation")
	}
	var result struct {
		RegisterResponse
		Error string
	}
	err = c.rpc(ctx, http.MethodPost, "/machine/register", registration, &result, request.OldNodeKey, request.NodeKey)
	if err != nil {
		return nil, E.Cause(err, "register node")
	}
	if result.Error != "" {
		return nil, E.Cause(errRejected, "register node: ", result.Error)
	}
	return &result.RegisterResponse, nil
}
