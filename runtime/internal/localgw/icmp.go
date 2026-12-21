package localgw

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// handleICMPInbound intercepts IPv4 ICMP Echo Requests (Type 8, Code 0) after
// the source-IP gate (src == HostIP) so gVisor never auto-replies to unowned IPs
// in promiscuous mode. Returns true when the packet has been completely handled
// (replied or dropped) and must not be forwarded to gVisor.
func (g *Gateway) handleICMPInbound(raw []byte, ihl int) bool {
	ipHdr := header.IPv4(raw)
	if ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return false
	}

	// Never let fragmented ICMP bypass the Echo ownership check via reassembly.
	if ipHdr.FragmentOffset() != 0 || (ipHdr.Flags()&header.IPv4FlagMoreFragments) != 0 {
		g.icmpEchoDropped.Add(1)
		return true
	}

	totalLen := int(ipHdr.TotalLength())
	if totalLen < ihl || totalLen > len(raw) {
		g.droppedMalformed.Add(1)
		return true
	}
	if !ipHdr.IsChecksumValid() {
		g.droppedMalformed.Add(1)
		return true
	}

	icmpBytes := raw[ihl:totalLen]
	if len(icmpBytes) < header.ICMPv4MinimumSize {
		g.icmpEchoDropped.Add(1)
		return true
	}

	icmpHdr := header.ICMPv4(icmpBytes)
	if icmpHdr.Type() != header.ICMPv4Echo {
		return false
	}

	g.inboundAccepted.Add(1)

	if icmpHdr.Code() != 0 || checksum.Checksum(icmpBytes, 0) != 0xffff {
		g.icmpEchoDropped.Add(1)
		return true
	}

	dstIP := netip.AddrFrom4([4]byte{raw[16], raw[17], raw[18], raw[19]})
	if !g.isOwnedICMPDest(dstIP) {
		g.icmpEchoDropped.Add(1)
		return true
	}

	reply := buildICMPEchoReply(dstIP, g.cfg.HostIP, icmpBytes)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(reply),
	})
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	written, _ := g.ep.WritePackets(pkts)
	pkt.DecRef()
	if written == 1 {
		g.icmpEchoReplies.Add(1)
	} else {
		g.icmpEchoDropped.Add(1)
	}
	return true
}

func (g *Gateway) isOwnedICMPDest(dstIP netip.Addr) bool {
	if dstIP == g.cfg.DNSIP {
		return true
	}
	if entry, found := g.book.Lookup(dstIP); found {
		if g.router == nil {
			return false
		}
		curProfile, curGen, err := g.router.RouteLocked(entry.Hostname)
		if err == nil && curProfile == entry.OwnerProfileID && curGen == entry.PolicyGen {
			return true
		}
		g.book.Delete(dstIP)
		return false
	}
	if g.router != nil {
		if route, ok := g.LookupCIDR(dstIP); ok {
			return g.isCIDRRouteLive(dstIP, route)
		}
	}
	return false
}

func buildICMPEchoReply(src, dst netip.Addr, reqICMP []byte) []byte {
	totalLen := header.IPv4MinimumSize + len(reqICMP)
	reply := make([]byte, totalLen)
	ip := header.IPv4(reply)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen), // #nosec G115 -- bounded by MTU/IPv4 max packet size
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	icmpOut := header.ICMPv4(reply[header.IPv4MinimumSize:])
	copy(icmpOut, reqICMP)
	icmpOut.SetType(header.ICMPv4EchoReply)
	icmpOut.SetCode(0)
	icmpOut.SetChecksum(0)
	icmpOut.SetChecksum(header.ICMPv4Checksum(icmpOut, 0))
	return reply
}
