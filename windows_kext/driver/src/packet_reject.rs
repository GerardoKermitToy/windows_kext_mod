//! Stateless rejection of packet-layer and inbound ALE Block decisions. The
//! original packet must be absorbed so TCP/IP cannot generate a second error.
use alloc::{vec, vec::Vec};
use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Packet,
    Ipv6Packet, TcpPacket, TcpSeqNumber, UdpPacket, IPV4_HEADER_LEN, IPV6_HEADER_LEN,
};

use crate::ipv6_packet::walk_ipv6_headers;

const ICMP_HEADER_LEN: usize = 8;
const TCP_HEADER_LEN: usize = 20;

/// Constructs at most one response addressed to the original sender. Invalid,
/// fragmented, non-unicast and non-TCP/UDP packets (including ICMP errors), and
/// TCP resets, deliberately receive no response. No packet or policy state is
/// retained here; ownership/completion remains with the existing network injector.
pub(crate) fn build_block_response(packet: &[u8], ipv6: bool) -> Option<Vec<u8>> {
    let (source, destination, protocol, offset, total_len) = if ipv6 {
        let ip = Ipv6Packet::new_checked(packet).ok()?;
        if ip.version() != 6 || ip.payload_len() == 0 {
            return None;
        }
        let headers = walk_ipv6_headers(&packet[..ip.total_len()], true);
        if !headers.resolved || headers.is_fragment || headers.active_routing_header {
            return None;
        }
        (
            IpAddress::Ipv6(ip.src_addr()),
            IpAddress::Ipv6(ip.dst_addr()),
            headers.protocol,
            headers.transport_offset,
            ip.total_len(),
        )
    } else {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        if ip.version() != 4
            || ip.header_len() < IPV4_HEADER_LEN as u8
            || ip.more_frags()
            || ip.frag_offset() != 0
        {
            return None;
        }
        (
            IpAddress::Ipv4(ip.src_addr()),
            IpAddress::Ipv4(ip.dst_addr()),
            ip.next_header(),
            ip.header_len() as usize,
            ip.total_len() as usize,
        )
    };
    if !is_unicast(source) || !is_unicast(destination) {
        return None;
    }
    let original = packet.get(..total_len)?;
    let transport = original.get(offset..)?;
    let ip_len = if ipv6 {
        IPV6_HEADER_LEN
    } else {
        IPV4_HEADER_LEN
    };
    let mut response = match protocol {
        IpProtocol::Udp => {
            UdpPacket::new_checked(transport).ok()?;
            // RFC 1812: quote as much as fits in 576 bytes; RFC 4443: fit
            // the IPv6 minimum MTU. Include the original options/extensions.
            let mtu = if ipv6 { 1280 } else { 576 };
            let quote_len = original.len().min(mtu - ip_len - ICMP_HEADER_LEN);
            let mut response = vec![0; ip_len + ICMP_HEADER_LEN + quote_len];
            response[ip_len + ICMP_HEADER_LEN..].copy_from_slice(&original[..quote_len]);
            if ipv6 {
                let mut icmp = Icmpv6Packet::new_unchecked(&mut response[ip_len..]);
                icmp.set_msg_type(Icmpv6Message::DstUnreachable);
                icmp.set_msg_code(4); // Destination Unreachable / Port Unreachable
                let (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) = (destination, source) else {
                    return None;
                };
                icmp.fill_checksum(&src, &dst);
            } else {
                let mut icmp = Icmpv4Packet::new_unchecked(&mut response[ip_len..]);
                icmp.set_msg_type(Icmpv4Message::DstUnreachable);
                icmp.set_msg_code(3); // Destination Unreachable / Port Unreachable
                icmp.fill_checksum();
            }
            response
        }
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(transport).ok()?;
            if tcp.rst() {
                return None;
            }
            let mut response = vec![0; ip_len + TCP_HEADER_LEN];
            let mut reset = TcpPacket::new_unchecked(&mut response[ip_len..]);
            reset.set_header_len(TCP_HEADER_LEN as u8);
            reset.set_src_port(tcp.dst_port());
            reset.set_dst_port(tcp.src_port());
            reset.set_rst(true);
            // RFC 9293 section 3.10.7.1: ACK segments supply the reset's SEQ;
            // otherwise acknowledge SEG.SEQ + SEG.LEN, counting SYN and FIN.
            if tcp.ack() {
                reset.set_seq_number(tcp.ack_number());
            } else {
                reset.set_seq_number(TcpSeqNumber(0));
                reset.set_ack(true);
                reset.set_ack_number(tcp.seq_number() + tcp.segment_len());
            }
            reset.fill_checksum(&destination, &source);
            response
        }
        _ => return None,
    };
    let response_len = response.len();
    let response_protocol = if protocol == IpProtocol::Tcp {
        IpProtocol::Tcp
    } else if ipv6 {
        IpProtocol::Icmpv6
    } else {
        IpProtocol::Icmp
    };
    match (destination, source) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            let mut ip = Ipv4Packet::new_unchecked(&mut response);
            ip.set_version(4);
            ip.set_header_len(IPV4_HEADER_LEN as u8);
            ip.set_total_len(response_len as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(response_protocol);
            ip.set_src_addr(src);
            ip.set_dst_addr(dst);
            ip.fill_checksum();
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            let mut ip = Ipv6Packet::new_unchecked(&mut response);
            ip.set_version(6);
            ip.set_payload_len((response_len - IPV6_HEADER_LEN) as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(response_protocol);
            ip.set_src_addr(src);
            ip.set_dst_addr(dst);
        }
        _ => return None,
    }
    Some(response)
}

#[cfg(test)]
mod tests;

fn is_unicast(address: IpAddress) -> bool {
    match address {
        IpAddress::Ipv4(ip) => {
            // 0/8 cannot identify a sender. Limited broadcast/multicast must
            // never elicit an error (RFC 1122 section 3.2.2).
            ip.octets()[0] != 0 && !ip.is_broadcast() && !ip.is_multicast()
        }
        IpAddress::Ipv6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    }
}
