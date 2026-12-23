package derp

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

func (c *Client) connect(ctx context.Context, region *Region) (*ClientConn, error) {
	var errors []error
	nodes := common.Filter(region.Nodes, func(node *Node) bool { return !node.STUNOnly })
	for index, node := range nodes {
		options := dialOptions{privateKey: c.options.PrivateKey, appName: c.options.AppName}
		if node != region.Nodes[0] {
			options.idealNode = region.Nodes[0].Name
		}
		c.options.Logger.TraceContext(ctx, "dial DERP ", region.RegionID, " at ", node.destination())
		timeout := connectTimeout
		if index+1 < len(nodes) {
			timeout = nodeDialTimeout
		}
		conn, host, err := c.dialNode(ctx, node, timeout)
		if err == nil {
			options.host = host
			var session *ClientConn
			session, err = dial(ctx, conn, options)
			if err == nil {
				return session, nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errors = append(errors, E.Cause(err, node.Name))
	}
	if len(errors) == 0 {
		return nil, E.New("no DERP nodes in region ", region.RegionID)
	}
	return nil, E.Errors(errors...)
}

func (n *Node) destination() M.Socksaddr {
	return M.ParseSocksaddrHostPort(n.HostName, cmp.Or(uint16(n.DERPPort), 443))
}

func (c *Client) dialNode(ctx context.Context, node *Node, dialTimeout time.Duration) (net.Conn, string, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	addresses, err := node.Addresses(ctx, c.options.Lookup)
	if err != nil {
		return nil, "", err
	}
	destination := node.destination()
	dialCtx, cancelDial := context.WithTimeout(ctx, dialTimeout)
	defer cancelDial()
	raw, err := N.DialParallel(dialCtx, c.options.Dialer, N.NetworkTCP, destination, addresses, addresses[0].Is6(), 0)
	if err != nil {
		return nil, "", err
	}
	var conn net.Conn
	if node.TLSConfig != nil {
		conn, err = aTLS.ClientHandshake(ctx, raw, node.TLSConfig)
		if serverName := node.TLSConfig.ServerName(); serverName != "" {
			destination = M.ParseSocksaddrHostPort(serverName, destination.Port)
		}
	} else {
		conn, err = c.handshakeNode(ctx, raw, node)
	}
	if err != nil {
		raw.Close()
		return nil, "", err
	}
	host := destination.AddrString()
	if destination.Port != 443 || destination.IsIPv6() {
		host = destination.String()
	}
	return conn, host, nil
}

func (c *Client) handshakeNode(ctx context.Context, raw net.Conn, node *Node) (net.Conn, error) {
	config := c.options.TLSConfig.Clone()
	config.ServerName = node.HostName
	config.NextProtos = []string{"http/1.1"}
	if pin, pinned := strings.CutPrefix(node.CertName, "sha256-raw:"); pinned {
		hash, err := hex.DecodeString(pin)
		if err != nil || len(hash) != sha256.Size {
			return nil, E.New("invalid DERP certificate fingerprint")
		}
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			actual := sha256.Sum256(state.PeerCertificates[0].Raw)
			if !bytes.Equal(hash, actual[:]) {
				return E.New("DERP certificate fingerprint mismatch")
			}
			return nil
		}
	} else if node.CertName != "" && node.CertName != node.HostName {
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			options := x509.VerifyOptions{Roots: config.RootCAs, DNSName: node.CertName, Intermediates: x509.NewCertPool()}
			if config.Time != nil {
				options.CurrentTime = config.Time()
			}
			for _, cert := range state.PeerCertificates[1:] {
				options.Intermediates.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(options)
			return err
		}
	} else if node.InsecureForTests {
		config.InsecureSkipVerify = true
	}
	conn := tls.Client(raw, config)
	err := conn.HandshakeContext(ctx)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) Probe(ctx context.Context, node *Node) (time.Duration, error) {
	conn, host, err := c.dialNode(ctx, node, connectTimeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(connectTimeout))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/derp/probe", nil)
	if err != nil {
		return 0, err
	}
	request.Close = true
	start := time.Now()
	err = request.Write(conn)
	if err != nil {
		return 0, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return 0, err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, E.New("DERP probe: ", response.Status)
	}
	return time.Since(start), nil
}
