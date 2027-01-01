package policy

import "net/netip"

func (p *Policy) CanUseExitNode(source netip.Addr) bool {
	internet := netip.IPv4Unspecified()
	if source.Is6() {
		internet = netip.MustParseAddr("2000::")
	}
	return p.Allow(6, netip.AddrPortFrom(source, 0), netip.AddrPortFrom(internet, 53))
}
