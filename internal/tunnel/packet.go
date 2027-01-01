package tunnel

import (
	"encoding/binary"
	"net/netip"

	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

const (
	tcp   = uint8(header.TCPProtocolNumber)
	udp   = uint8(header.UDPProtocolNumber)
	icmp4 = uint8(header.ICMPv4ProtocolNumber)
	icmp6 = uint8(header.ICMPv6ProtocolNumber)
	tsmp  = 99
)

const minFragmentOffset = header.IPv4MaximumHeaderSize + header.TCPMinimumSize

type packet struct {
	network        header.Network
	protocol       uint8
	transport      []byte
	source         netip.AddrPort
	destination    netip.AddrPort
	fragmentID     uint32
	fragmentOffset int
	more           bool
	continuation   bool
}

func parsePacket(data []byte) (packet, bool) {
	var p packet
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.protocol = ip.Protocol()
		p.transport = ip.Payload()
		p.fragmentOffset = int(ip.FragmentOffset())
		p.more, p.continuation = ip.More(), p.fragmentOffset != 0
		p.fragmentID = uint32(ip.ID())
	case header.IPv6Version:
		ip := header.IPv6(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.protocol = ip.NextHeader()
		p.transport = ip.Payload()
		if !p.skipExtensionHeaders() {
			return packet{}, false
		}
	default:
		return packet{}, false
	}
	p.source = netip.AddrPortFrom(p.network.SourceAddr(), 0)
	p.destination = netip.AddrPortFrom(p.network.DestinationAddr(), 0)
	if p.continuation {
		return p, true
	}
	switch p.protocol {
	case tcp:
		segment := header.TCP(p.transport)
		if len(segment) < header.TCPMinimumSize || segment.DataOffset() < header.TCPMinimumSize || int(segment.DataOffset()) > len(segment) {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(p.source.Addr(), segment.SourcePort())
		p.destination = netip.AddrPortFrom(p.destination.Addr(), segment.DestinationPort())
	case udp:
		datagram := header.UDP(p.transport)
		if len(datagram) < header.UDPMinimumSize {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(p.source.Addr(), datagram.SourcePort())
		p.destination = netip.AddrPortFrom(p.destination.Addr(), datagram.DestinationPort())
	case icmp4, icmp6:
		if len(p.transport) < header.ICMPv4MinimumSize {
			return packet{}, false
		}
	}
	return p, true
}

func (p *packet) skipExtensionHeaders() bool {
	for p.protocol == uint8(header.IPv6HopByHopOptionsExtHdrIdentifier) || p.protocol == uint8(header.IPv6DestinationOptionsExtHdrIdentifier) {
		if len(p.transport) < 2 {
			return false
		}
		size := (int(p.transport[1]) + 1) * 8
		if size > len(p.transport) {
			return false
		}
		p.protocol, p.transport = p.transport[0], p.transport[size:]
	}
	if p.protocol == header.IPv6FragmentHeader {
		fragment := header.IPv6Fragment(p.transport)
		if !fragment.IsValid() {
			return false
		}
		p.protocol, p.transport = fragment.NextHeader(), fragment.Payload()
		p.fragmentOffset = int(fragment.FragmentOffset()) * header.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit
		p.more, p.continuation = fragment.More(), p.fragmentOffset != 0
		p.fragmentID = fragment.ID()
	}
	return true
}

func (p *packet) embeddedPacket() (packet, bool) {
	var original packet
	data := p.transport[header.ICMPv4MinimumSize:]
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if len(ip) < header.IPv4MinimumSize || ip.HeaderLength() < header.IPv4MinimumSize || int(ip.HeaderLength()) > len(ip) {
			return packet{}, false
		}
		original.network = ip
		original.protocol = ip.Protocol()
		original.transport = ip[ip.HeaderLength():]
		original.continuation = ip.FragmentOffset() != 0
	case header.IPv6Version:
		ip := header.IPv6(data)
		if len(ip) < header.IPv6MinimumSize {
			return packet{}, false
		}
		original.network = ip
		original.protocol = ip.NextHeader()
		original.transport = ip[header.IPv6MinimumSize:]
		if !original.skipExtensionHeaders() {
			return packet{}, false
		}
	default:
		return packet{}, false
	}
	if original.continuation || original.protocol != tcp && original.protocol != udp || len(original.transport) < header.ICMPv4MinimumErrorPayloadSize {
		return packet{}, false
	}
	original.source = netip.AddrPortFrom(original.network.SourceAddr(), binary.BigEndian.Uint16(original.transport))
	original.destination = netip.AddrPortFrom(original.network.DestinationAddr(), binary.BigEndian.Uint16(original.transport[2:]))
	return original, true
}

func (p *packet) fragment() fragment {
	return fragment{
		source:      p.source.Addr(),
		destination: p.destination.Addr(),
		protocol:    p.protocol,
		id:          p.fragmentID,
	}
}

func (p *packet) isICMPError() bool {
	switch p.protocol {
	case icmp4:
		switch header.ICMPv4(p.transport).Type() {
		case header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded, header.ICMPv4ParamProblem:
			return true
		}
	case icmp6:
		return header.ICMPv6(p.transport).Type().IsErrorType()
	}
	return false
}

func (p *packet) isEchoRequest() bool {
	return p.protocol == icmp4 && header.ICMPv4(p.transport).Type() == header.ICMPv4Echo ||
		p.protocol == icmp6 && header.ICMPv6(p.transport).Type() == header.ICMPv6EchoRequest
}

func (p *packet) isEchoReply() bool {
	return p.protocol == icmp4 && header.ICMPv4(p.transport).Type() == header.ICMPv4EchoReply ||
		p.protocol == icmp6 && header.ICMPv6(p.transport).Type() == header.ICMPv6EchoReply
}

func (p *packet) rewriteAddress(source bool, address netip.Addr) {
	newAddress := tcpip.AddrFromSlice(address.AsSlice())
	var oldAddress tcpip.Address
	if source {
		oldAddress = p.network.SourceAddress()
		p.source = netip.AddrPortFrom(address, p.source.Port())
		if ip, isIPv4 := p.network.(header.IPv4); isIPv4 {
			ip.SetSourceAddressWithChecksumUpdate(newAddress)
		} else {
			p.network.SetSourceAddress(newAddress)
		}
	} else {
		oldAddress = p.network.DestinationAddress()
		p.destination = netip.AddrPortFrom(address, p.destination.Port())
		if ip, isIPv4 := p.network.(header.IPv4); isIPv4 {
			ip.SetDestinationAddressWithChecksumUpdate(newAddress)
		} else {
			p.network.SetDestinationAddress(newAddress)
		}
	}
	if p.continuation {
		return
	}
	switch p.protocol {
	case tcp:
		header.TCP(p.transport).UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress, true)
	case udp:
		datagram := header.UDP(p.transport)
		if address.Is4() && datagram.Checksum() == 0 {
			return
		}
		datagram.UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress, true)
		if datagram.Checksum() == 0 {
			datagram.SetChecksum(0xffff)
		}
	case icmp6:
		header.ICMPv6(p.transport).UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress)
	}
}

func masquerade(p *peer.Config, address netip.Addr) netip.Addr {
	if address.Is4() {
		return p.Masquerade4
	}
	return p.Masquerade6
}

func (t *Tunnel) ipPacket(source, destination netip.Addr, protocol uint8, message []byte) *buf.Buffer {
	if source.Is4() {
		size := header.IPv4MinimumSize + len(message)
		packet := t.writer.NewPacket(size)
		ip := header.IPv4(packet.Extend(size))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			TTL:         64,
			Protocol:    protocol,
			SrcAddr:     source,
			DstAddr:     destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		copy(ip.Payload(), message)
		return packet
	}
	size := header.IPv6MinimumSize + len(message)
	packet := t.writer.NewPacket(size)
	ip := header.IPv6(packet.Extend(size))
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(message)),
		TransportProtocol: tcpip.TransportProtocolNumber(protocol),
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	copy(ip.Payload(), message)
	return packet
}
