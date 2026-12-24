package derp

import (
	"context"
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common"
	aTLS "github.com/sagernet/sing/common/tls"
)

type Map struct {
	Regions            map[int]*Region
	HomeParams         *HomeParams `json:",omitempty"`
	OmitDefaultRegions bool        `json:"omitDefaultRegions,omitempty"`
}

type HomeParams struct {
	RegionScore map[int]float64
}

type Region struct {
	RegionID        int
	RegionCode      string
	RegionName      string
	Avoid           bool
	NoMeasureNoHome bool
	Nodes           []*Node
}

type Node struct {
	Name             string
	RegionID         int
	HostName         string
	CertName         string
	IPv4             string
	IPv6             string
	DERPPort         int
	STUNPort         int
	STUNOnly         bool
	InsecureForTests bool
	TLSConfig        aTLS.Config `json:"-"`
}

func (r *Region) sameNodes(other *Region) bool {
	return r == other || other != nil && slices.EqualFunc(r.Nodes, other.Nodes, func(a, b *Node) bool {
		return *a == *b
	})
}

func (n *Node) StaticAddresses() []netip.Addr {
	var addresses []netip.Addr
	if address, err := netip.ParseAddr(n.IPv4); err == nil && address.Is4() {
		addresses = append(addresses, address)
	}
	if address, err := netip.ParseAddr(n.IPv6); err == nil && address.Is6() {
		addresses = append(addresses, address)
	}
	return addresses
}

func (n *Node) needsLookup() bool {
	return n.HostName != "" && (n.IPv4 == "" || n.IPv6 == "")
}

func (n *Node) LookupAddresses(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	if !n.needsLookup() {
		return nil, nil
	}
	var resolved []netip.Addr
	if address, err := netip.ParseAddr(n.HostName); err == nil {
		resolved = []netip.Addr{address}
	} else {
		resolved, err = lookup(ctx, n.HostName)
		if err != nil {
			return nil, err
		}
	}
	return common.Filter(common.Map(resolved, netip.Addr.Unmap), func(address netip.Addr) bool {
		return address.Is4() && n.IPv4 == "" || address.Is6() && n.IPv6 == ""
	}), nil
}
