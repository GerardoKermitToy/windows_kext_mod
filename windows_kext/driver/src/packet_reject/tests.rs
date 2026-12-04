use super::*;
use smoltcp::wire::{Ipv4Address, Ipv6Address};

fn addresses(ipv6: bool) -> (IpAddress, IpAddress) {
    if ipv6 {
        (
            IpAddress::Ipv6(Ipv6Address::LOCALHOST),
            IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
        )
    } else {
        (
            IpAddress::Ipv4(Ipv4Address::new(192, 0, 2, 1)),
            IpAddress::Ipv4(Ipv4Address::new(192, 0, 2, 2)),
        )
    }
}

fn packet(ipv6: bool, protocol: IpProtocol, payload_len: usize) -> Vec<u8> {
    let offset = if ipv6 { 40 } else { 20 };
    let length = offset + payload_len;
    let mut packet = vec![0; length];
    let (src, dst) = addresses(ipv6);
    match (src, dst) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            let mut ip = Ipv4Packet::new_unchecked(&mut packet);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(length as u16);
            ip.set_next_header(protocol);
            ip.set_src_addr(src);
            ip.set_dst_addr(dst);
            ip.set_hop_limit(64);
            ip.fill_checksum();
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            let mut ip = Ipv6Packet::new_unchecked(&mut packet);
            ip.set_version(6);
            ip.set_payload_len(payload_len as u16);
            ip.set_next_header(protocol);
            ip.set_src_addr(src);
            ip.set_dst_addr(dst);
            ip.set_hop_limit(64);
        }
        _ => unreachable!(),
    }
    match protocol {
        IpProtocol::Udp => {
            let mut udp = UdpPacket::new_unchecked(&mut packet[offset..]);
            udp.set_src_port(40001);
            udp.set_dst_port(40002);
            udp.set_len(payload_len as u16);
            udp.fill_checksum(&src, &dst);
        }
        IpProtocol::Tcp => {
            let mut tcp = TcpPacket::new_unchecked(&mut packet[offset..]);
            tcp.set_header_len(20);
            tcp.set_src_port(40001);
            tcp.set_dst_port(40002);
            tcp.set_seq_number(TcpSeqNumber(-3)); // 0xfffffffd, tests wraparound
            tcp.set_ack_number(TcpSeqNumber(123456));
            tcp.fill_checksum(&src, &dst);
        }
        _ => {}
    }
    packet
}

fn assert_reply_ip(reply: &[u8], ipv6: bool, protocol: IpProtocol) -> usize {
    let (source, destination) = addresses(ipv6);
    if ipv6 {
        let ip = Ipv6Packet::new_checked(reply).unwrap();
        assert_eq!(IpAddress::Ipv6(ip.src_addr()), destination);
        assert_eq!(IpAddress::Ipv6(ip.dst_addr()), source);
        assert_eq!(ip.next_header(), protocol);
        assert_eq!(ip.total_len(), reply.len());
        40
    } else {
        let ip = Ipv4Packet::new_checked(reply).unwrap();
        assert_eq!(IpAddress::Ipv4(ip.src_addr()), destination);
        assert_eq!(IpAddress::Ipv4(ip.dst_addr()), source);
        assert_eq!(ip.next_header(), protocol);
        assert_eq!(ip.total_len() as usize, reply.len());
        assert!(ip.verify_checksum());
        20
    }
}

#[test]
fn udp_port_unreachable_quotes_original_and_has_valid_checksums() {
    for ipv6 in [false, true] {
        for payload in [8, 9, 128, 2000] {
            let original = packet(ipv6, IpProtocol::Udp, payload);
            let reply = build_block_response(&original, ipv6).unwrap();
            let offset = assert_reply_ip(
                &reply,
                ipv6,
                if ipv6 {
                    IpProtocol::Icmpv6
                } else {
                    IpProtocol::Icmp
                },
            );
            let (src, dst) = addresses(ipv6);
            if ipv6 {
                let icmp = Icmpv6Packet::new_checked(&reply[offset..]).unwrap();
                assert_eq!(icmp.msg_type(), Icmpv6Message::DstUnreachable);
                assert_eq!(icmp.msg_code(), 4);
                let (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) = (src, dst) else {
                    unreachable!()
                };
                assert!(icmp.verify_checksum(&dst, &src));
            } else {
                let icmp = Icmpv4Packet::new_checked(&reply[offset..]).unwrap();
                assert_eq!(icmp.msg_type(), Icmpv4Message::DstUnreachable);
                assert_eq!(icmp.msg_code(), 3);
                assert!(icmp.verify_checksum());
            }
            assert_eq!(&reply[offset + 4..offset + 8], &[0; 4]);
            assert_eq!(&reply[offset + 8..], &original[..reply.len() - offset - 8]);
            assert_eq!(
                reply.len(),
                (offset + 8 + original.len()).min(if ipv6 { 1280 } else { 576 })
            );
            // The generated ICMP error must not elicit an error of its own.
            assert!(build_block_response(&reply, ipv6).is_none());
        }
    }
}

#[test]
fn tcp_reset_sequence_ack_flags_and_checksums_follow_rfc9293() {
    for ipv6 in [false, true] {
        let offset = if ipv6 { 40 } else { 20 };
        for (flags, payload, expected_seq, expected_ack) in [
            (0x02, 0, 0, Some(-2)),  // SYN
            (0x02, 7, 0, Some(5)),   // SYN + data, wrapping sequence space
            (0x01, 5, 0, Some(3)),   // FIN + data
            (0x00, 3, 0, Some(0)),   // no ACK/SYN/FIN
            (0x10, 4, 123456, None), // ACK
            (0x12, 0, 123456, None), // SYN+ACK
        ] {
            let mut original = packet(ipv6, IpProtocol::Tcp, 20 + payload);
            original[offset + 13] = flags;
            let reply = build_block_response(&original, ipv6).unwrap();
            assert_eq!(assert_reply_ip(&reply, ipv6, IpProtocol::Tcp), offset);
            assert_eq!(reply.len(), offset + 20);
            let reset = TcpPacket::new_checked(&reply[offset..]).unwrap();
            assert_eq!(reset.src_port(), 40002);
            assert_eq!(reset.dst_port(), 40001);
            assert_eq!(reset.seq_number(), TcpSeqNumber(expected_seq));
            assert_eq!(reset.ack(), expected_ack.is_some());
            assert_eq!(reset.ack_number(), TcpSeqNumber(expected_ack.unwrap_or(0)));
            assert_eq!(
                reply[offset + 13],
                if expected_ack.is_some() { 0x14 } else { 0x04 }
            );
            assert_eq!(reset.window_len(), 0);
            let (src, dst) = addresses(ipv6);
            assert!(reset.verify_checksum(&dst, &src));
            assert!(build_block_response(&reply, ipv6).is_none());
        }
    }
}

#[test]
fn ipv4_options_are_quoted_but_not_copied_to_response_header() {
    let mut original = packet(false, IpProtocol::Udp, 12);
    original.splice(20..20, [1, 1, 1, 0]);
    let length = original.len();
    let mut ip = Ipv4Packet::new_unchecked(&mut original);
    ip.set_header_len(24);
    ip.set_total_len(length as u16);
    ip.fill_checksum();
    let reply = build_block_response(&original, false).unwrap();
    assert_eq!(&reply[28..], original);
    assert_eq!(reply[0], 0x45);
}

#[test]
fn ipv6_extensions_are_quoted_and_tcp_sequence_uses_transport_not_extensions() {
    for protocol in [IpProtocol::Udp, IpProtocol::Tcp] {
        let mut original = packet(true, protocol, 24);
        let mut extension = [0; 8];
        extension[0] = u8::from(protocol);
        original.splice(40..40, extension);
        let payload_len = original.len() - 40;
        let mut ip = Ipv6Packet::new_unchecked(&mut original);
        ip.set_next_header(IpProtocol::Ipv6Opts);
        ip.set_payload_len(payload_len as u16);
        let reply = build_block_response(&original, true).unwrap();
        if protocol == IpProtocol::Udp {
            assert_eq!(&reply[48..], original);
        } else {
            let tcp = TcpPacket::new_checked(&reply[40..]).unwrap();
            assert_eq!(tcp.ack_number(), TcpSeqNumber(1)); // -3 + four data bytes
            let (src, dst) = addresses(true);
            assert!(tcp.verify_checksum(&dst, &src));
        }
    }
}

#[test]
fn truncated_and_malformed_packets_do_not_elicit_a_response() {
    for ipv6 in [false, true] {
        for protocol in [IpProtocol::Tcp, IpProtocol::Udp] {
            let mut original = packet(ipv6, protocol, 32);
            for length in 0..original.len() {
                assert!(build_block_response(&original[..length], ipv6).is_none());
            }
            let offset = if ipv6 { 40 } else { 20 };
            if protocol == IpProtocol::Tcp {
                original[offset + 12] = 0xf0; // declared header beyond the segment
            } else {
                original[offset + 4..offset + 6].copy_from_slice(&1000_u16.to_be_bytes());
            }
            assert!(build_block_response(&original, ipv6).is_none());
        }
        let mut original = packet(ipv6, IpProtocol::Udp, 8);
        original[0] = if ipv6 { 0x40 } else { 0x64 };
        assert!(build_block_response(&original, ipv6).is_none());
    }
    let mut original = packet(false, IpProtocol::Udp, 8);
    original[0] = 0x44;
    assert!(build_block_response(&original, false).is_none());
}

#[test]
fn multicast_broadcast_and_unspecified_addresses_never_elicit_responses() {
    for protocol in [IpProtocol::Udp, IpProtocol::Tcp] {
        for address in [
            Ipv4Address::BROADCAST,
            Ipv4Address::UNSPECIFIED,
            Ipv4Address::new(239, 1, 2, 3),
            Ipv4Address::new(0, 1, 2, 3),
        ] {
            for source in [false, true] {
                let mut original = packet(false, protocol, 24);
                let mut ip = Ipv4Packet::new_unchecked(&mut original);
                if source {
                    ip.set_src_addr(address);
                } else {
                    ip.set_dst_addr(address);
                }
                assert!(build_block_response(&original, false).is_none());
            }
        }
        for address in [
            Ipv6Address::UNSPECIFIED,
            Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        ] {
            for source in [false, true] {
                let mut original = packet(true, protocol, 24);
                let mut ip = Ipv6Packet::new_unchecked(&mut original);
                if source {
                    ip.set_src_addr(address);
                } else {
                    ip.set_dst_addr(address);
                }
                assert!(build_block_response(&original, true).is_none());
            }
        }
    }
}

#[test]
fn fragments_and_active_ipv6_routing_do_not_elicit_responses() {
    for bits in [0x2000_u16, 0x0001] {
        let mut original = packet(false, IpProtocol::Udp, 16);
        original[6..8].copy_from_slice(&bits.to_be_bytes());
        assert!(build_block_response(&original, false).is_none());
    }
    for (protocol, bits) in [(IpProtocol::Ipv6Frag, 1), (IpProtocol::Ipv6Route, 1)] {
        let mut original = packet(true, IpProtocol::Udp, 24);
        original.splice(40..40, [17, 0, 0, bits, 0, 0, 0, 0]);
        let payload_len = original.len() - 40;
        let mut ip = Ipv6Packet::new_unchecked(&mut original);
        ip.set_next_header(protocol);
        ip.set_payload_len(payload_len as u16);
        assert!(build_block_response(&original, true).is_none());
    }
}
