package derp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

func TestMesh(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	type relay struct {
		server *derp.Server
		host   string
		dial   func(context.Context) (net.Conn, error)
	}
	type packet struct {
		destination int
		source      key.NodePublic
		data        string
	}
	keys := [2]key.NodePrivate{key.NewNode(), key.NewNode()}
	meshKey, err := derp.ParseMeshKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	var relays [2]relay
	var clients [2]*derp.Client
	received := make(chan packet)
	for index, privateKey := range keys {
		server, err := derp.NewServer(derp.ServerOptions{
			Context:    ctx,
			Logger:     logger.NOP(),
			PrivateKey: key.NewNode(),
			MeshKey:    meshKey,
			Admission:  derp.Admission{Keys: []key.NodePublic{privateKey.Public()}},
		})
		if err != nil {
			t.Fatal(err)
		}
		httpServer := httptest.NewTLSServer(server.Handler())
		t.Cleanup(httpServer.Close)
		t.Cleanup(func() { server.Close() })
		address := httpServer.Listener.Addr().(*net.TCPAddr).AddrPort()
		roots := x509.NewCertPool()
		roots.AddCert(httpServer.Certificate())
		config := &tls.Config{RootCAs: roots}
		relays[index] = relay{server, address.String(), func(ctx context.Context) (net.Conn, error) {
			return (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address.String())
		}}
		client := derp.NewClient(derp.ClientOptions{
			Context:    ctx,
			Logger:     logger.NOP(),
			Dialer:     N.SystemDialer,
			TLSConfig:  config,
			PrivateKey: privateKey,
			OnPacket: func(region int, source key.NodePublic, data *buf.Buffer) {
				defer data.Release()
				select {
				case received <- packet{index, source, string(data.Bytes())}:
				case <-ctx.Done():
				}
			},
		})
		node := &derp.Node{RegionID: 1, HostName: address.Addr().String(), DERPPort: int(address.Port())}
		region := &derp.Region{RegionID: 1, Nodes: []*derp.Node{node}}
		client.Update(&derp.Map{Regions: map[int]*derp.Region{1: region}}, 1)
		client.Resume()
		t.Cleanup(client.Suspend)
		clients[index] = client
	}
	for index, local := range relays {
		remote := relays[1-index]
		err := local.server.AddMesh(remote.host, remote.dial)
		if err != nil {
			t.Fatal(err)
		}
	}
	retry := time.NewTicker(20 * time.Millisecond)
	defer retry.Stop()
	var delivered [2]bool
	for !delivered[0] || !delivered[1] {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-retry.C:
			for index, client := range clients {
				err := client.Send(1, keys[1-index].Public(), []byte("mesh"))
				if err != nil {
					t.Fatal(err)
				}
			}
		case got := <-received:
			if got.source != keys[1-got.destination].Public() || got.data != "mesh" {
				t.Fatalf("unexpected packet: %+v", got)
			}
			delivered[got.destination] = true
		}
	}
}
