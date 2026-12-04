"""Verify rejection pcaps independently and export Wireshark-decoded evidence."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import subprocess

TSHARK = Path('C:/Program Files/Wireshark/tshark.exe')


def packets(path):
    data = path.read_bytes()
    assert data[:4] == b'\xd4\xc3\xb2\xa1', path
    linktype = struct.unpack_from('<I', data, 20)[0]
    offset = 24
    while offset < len(data):
        _, _, length, original = struct.unpack_from('<IIII', data, offset)
        assert length == original
        frame = data[offset + 16:offset + 16 + length]
        offset += 16 + length
        if linktype == 252:
            position = 0
            metadata = {}
            while True:
                tag, size = struct.unpack_from('!HH', frame, position)
                position += 4
                if tag == 0:
                    break
                metadata[tag] = frame[position:position+size]
                position += size
            proto = 58 if metadata[12].rstrip(b'\0') == b'icmpv6' else 6
            yield dict(version=6, protocol=proto, source=metadata[22], destination=metadata[23], body=frame[position:], ip=b'')
            continue
        if linktype == 1:
            frame = frame[14:]
        if not frame:
            continue
        version = frame[0] >> 4
        if version == 4:
            ihl = (frame[0] & 15) * 4
            length = struct.unpack_from('!H', frame, 2)[0]
            proto = frame[9]
            source, destination = frame[12:16], frame[16:20]
            frame = frame[:length]
            body = frame[ihl:]
        elif version == 6:
            proto = frame[6]
            source, destination = frame[8:24], frame[24:40]
            length = 40 + struct.unpack_from('!H', frame, 4)[0]
            frame = frame[:length]
            body = frame[40:]
        else:
            continue
        yield dict(version=version, protocol=proto, source=source, destination=destination, body=body, ip=frame)


def checksum(data):
    if len(data) & 1:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def verify_checksum(packet):
    if packet['version'] == 4:
        assert checksum(packet['ip'][:(packet['ip'][0] & 15) * 4]) == 0, 'bad IPv4 reply checksum'
    if packet['protocol'] == 1:
        prefix = b''
    elif packet['version'] == 4:
        prefix = packet['source'] + packet['destination'] + struct.pack('!BBH', 0, packet['protocol'], len(packet['body']))
    else:
        prefix = packet['source'] + packet['destination'] + struct.pack('!I3xB', len(packet['body']), packet['protocol'])
    assert checksum(prefix + packet['body']) == 0, 'bad reply transport checksum'


def tags(packets):
    return Counter(tag.decode() for packet in packets for tag in re.findall(rb'PM_BLOCK_TEST_\d+_\d+', packet['body']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    directory = args.directory
    result = json.loads((directory / 'result.json').read_text())
    assert result['failure'] is None and result['monitor_exit'] == 0
    ale_inbound = result.get('mode') == 'ale-inbound'
    linux = list(packets(directory / 'linux-eth0.pcap'))
    local = list(packets(directory / 'windows-iplevel.pcap'))
    errors = []
    resets = []
    for packet in linux + local:
        if packet['protocol'] in (1, 58):
            expected = b'\x03\x03' if packet['version'] == 4 else b'\x01\x04'
            if packet['body'].startswith(expected) and b'PM_BLOCK_TEST' in packet['body']:
                verify_checksum(packet)
                errors.append(packet)
        if packet['protocol'] == 6 and len(packet['body']) >= 20 and packet['body'][13] & 4:
            resets.append(packet)
    checks = []
    for case in result['cases']:
        lp, rp = case['local_port'], case['remote_port']
        protocol = 17 if case['protocol'] == 'UDP' else 6
        flow = [p for p in linux if p['protocol'] == protocol and len(p['body']) >= 4 and
                struct.unpack_from('!HH', p['body']) in ((lp, rp), (rp, lp))]
        controls = [p for p in flow if b'PM_ACCEPT_TEST' in p['body']]
        assert len(controls) == (0 if ale_inbound else 2), ('missing/duplicated warmup request or reply', case, len(controls))
        pool = local if case['direction'] == 'outbound' else linux
        if case['protocol'] == 'UDP':
            quoted = [p for p in pool if p['protocol'] in (1, 58) and b'PM_BLOCK_TEST' in p['body'] and
                      p['body'].startswith(b'\x03\x03' if p['version'] == 4 else b'\x01\x04')]
            expected_port = rp if case['direction'] == 'outbound' else lp
            counts = tags(quoted)
            expected = {f'PM_BLOCK_TEST_{expected_port}_{i}': 1 for i in range(5)}
            actual = {tag: count for tag, count in counts.items() if tag.startswith(f'PM_BLOCK_TEST_{expected_port}_')}
            assert actual == expected, ('missing/duplicate ICMP', case, actual)
            expected_errno = 111 if case['direction'] == 'inbound' else 10054
            assert len(case['errors']) == 5 and all(
                error.get('errno', error.get('error')) == expected_errno for error in case['errors']
            ), ('sender did not receive each ICMP error', case)
            originals = [p for p in linux if p['protocol'] == 17 and b'PM_BLOCK_TEST' in p['body'] and
                         struct.unpack_from('!HH', p['body']) in ((lp, rp), (rp, lp))]
            assert len(originals) == (5 if case['direction'] == 'inbound' else 0), ('UDP originals leaked/duplicated', case, len(originals))
            checks.append(dict(protocol='UDP', direction=case['direction'], sender_errors=5, capture_errors=5, duplicate_errors=0))
        else:
            if ale_inbound:
                originals = [p for p in flow if p['body'][13] & 2 and
                             struct.unpack_from('!HH', p['body']) == (rp, lp)]
            else:
                originals = [p for p in flow if b'PM_BLOCK_TEST' in p['body']]
            assert len(originals) == (1 if case['direction'] == 'inbound' else 0), ('TCP original leaked/duplicated', case, len(originals))
            source_port, destination_port = (rp, lp) if case['direction'] == 'outbound' else (lp, rp)
            replies = [p for p in pool if p['protocol'] == 6 and len(p['body']) >= 20 and p['body'][13] & 4 and
                       struct.unpack_from('!HH', p['body']) == (source_port, destination_port)]
            assert len(replies) == 1, ('missing/duplicate TCP RST', case, len(replies))
            verify_checksum(replies[0])
            reset = replies[0]['body']
            layer = 4 if ale_inbound else 3
            event = next(event for event in result['block_events'] if f'proto=6 layer={layer} local={lp} remote={rp} ' in event)
            original = bytes.fromhex(event.split('payload=')[1])
            if ale_inbound:
                syn = originals[0]
                assert original[13] == 2 and original[4:8] == syn['body'][4:8], ('not the ALE SYN', case)
                expected_ack = (struct.unpack_from('!I', original, 4)[0] + 1) & 0xffffffff
                assert reset[13] == 0x14 and reset[4:8] == b'\0' * 4
                assert struct.unpack_from('!I', reset, 8)[0] == expected_ack, ('wrong SYN reset ACK', case)
                assert replies[0]['source'] == syn['destination'] and replies[0]['destination'] == syn['source']
                assert case['error'].get('errno') == 111, ('sender did not receive connection refusal', case)
            else:
                offset = (original[0] & 15) * 4 if original[0] >> 4 == 4 else 40
                assert reset[13] == 4 and reset[4:8] == original[offset+8:offset+12], ('wrong RFC9293 RST', case)
            assert len(reset) == 20 and reset[14:16] == b'\0\0'
            checks.append(dict(protocol='TCP', direction=case['direction'], sender_errors=1, capture_errors=1, duplicate_errors=0))
    fields = ['frame.number', 'frame.time_epoch', '_ws.col.Source', '_ws.col.Destination', 'ip.src', 'ipv6.src', 'ip.dst', 'ipv6.dst',
              'tcp.srcport', 'tcp.dstport', 'tcp.flags', 'tcp.seq_raw', 'tcp.ack_raw', 'tcp.checksum.status',
              'icmp.type', 'icmp.code', 'icmp.checksum.status', 'icmpv6.type', 'icmpv6.code', 'icmpv6.checksum.status',
              'udp.srcport', 'udp.dstport', 'data.data', 'tcp.payload']
    for name in ('linux-eth0.pcap', 'windows-iplevel.pcap', 'windows.pcapng'):
        command = [str(TSHARK), '-n', '-r', str(directory / name), '-o', 'ip.check_checksum:TRUE',
                   '-o', 'tcp.check_checksum:TRUE', '-o', 'udp.check_checksum:TRUE', '-T', 'fields',
                   '-E', 'header=y', '-E', 'occurrence=f']
        for field in fields:
            command += ['-e', field]
        decoded = subprocess.run(command, capture_output=True, timeout=30)
        assert decoded.returncode == 0, decoded.stderr
        (directory / (name + '.tsv')).write_bytes(decoded.stdout)
    capture_log = (directory / 'dumpcap.log').read_text(errors='replace')
    drops = [int(value) for value in re.findall(r'Packets received/dropped on interface [^\n]*?: \d+/(\d+)', capture_log)]
    assert len(drops) == 2 and not any(drops), ('capture losses or missing interface statistics', drops)
    summary = dict(checks=checks, sender_errors=sum(c['sender_errors'] for c in checks),
                   capture_errors=sum(c['capture_errors'] for c in checks), duplicate_errors=0,
                   checksums_valid=True, tcp_sequence_numbers_valid=True)
    (directory / 'capture-verification.json').write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
