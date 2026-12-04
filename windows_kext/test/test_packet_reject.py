"""Administrator-only UDP/TCP Block regression against a Linux peer.

Default: accept ALE and block tagged IP packets. --ale-inbound instead blocks
the first receive/accept authorization, including incoming TCP SYN packets. SSH starts after READY, always with ConnectTimeout=30. Both sender error
and destination non-delivery are asserted. Wireshark captures and peer AF_PACKET
captures are retained; all sockets remain open until the capture snapshot.
"""
import argparse
import base64
from datetime import datetime
import hashlib
import json
from pathlib import Path
import queue
import shlex
import socket
import struct
import subprocess
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
WIFI = Path('C:/Program Files/Wireshark')


def write_pcap(path, frames, linktype):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for timestamp, data in frames:
            if isinstance(data, str):
                data = base64.b64decode(data)
            seconds = int(timestamp)
            f.write(struct.pack('<IIII', seconds, int((timestamp - seconds) * 1000000), len(data), len(data)))
            f.write(data)


class Peer:
    def __init__(self, args):
        code = Path(__file__).with_name('packet_reject_peer.py').read_text()
        self.process = subprocess.Popen([
            'ssh.exe', '-o', 'ConnectTimeout=30', '-o', 'BatchMode=yes', '-i', str(args.key),
            'root@192.168.219.15', 'python3 -u -c ' + shlex.quote(code)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.queue = queue.Queue()
        def read():
            for line in self.process.stdout:
                self.queue.put(line)
        self.thread = threading.Thread(target=read, daemon=True)
        self.thread.start()
        assert self.next().get('ready'), 'peer did not start'

    def next(self):
        try:
            result = json.loads(self.queue.get(timeout=35))
        except queue.Empty:
            raise AssertionError('peer timeout')
        assert 'fatal' not in result, result
        return result

    def call(self, op, **kwargs):
        self.process.stdin.write(json.dumps(dict(op=op, **kwargs)) + '\n')
        self.process.stdin.flush()
        return self.next()

    def close(self):
        self.call('quit')
        self.process.stdin.close()
        assert self.process.wait(timeout=10) == 0, self.process.stderr.read()


class RawCapture:
    def __init__(self, address, ipv6):
        self.frames = []
        self.pdus = []
        self.received = 0
        self.samples = []
        self.errors = []
        self.stop = threading.Event()
        self.s = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_RAW,
                               socket.IPPROTO_IP) # protocol 0 receives all IP, in both families
        self.s.bind(address)
        self.s.ioctl(socket.SIO_RCVALL, 3) # native RCVALL_IPLEVEL
        self.s.settimeout(.1)
        def read():
            while not self.stop.is_set():
                try:
                    data, source = self.s.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError as error:
                    self.errors.append(repr(error))
                    break
                self.received += 1
                if len(self.samples) < 3:
                    self.samples.append(data[:60].hex())
                timestamp = time.time()
                # IPv4 raw receive includes its IP header. Windows IPv6 raw
                # receive omits it: export the actual PDU with address metadata,
                # using Wireshark's standard Upper-PDU link type, not a fake IP
                # header. recvfrom supplies source; bind fixes destination.
                if not ipv6 and data and data[0] >> 4 == 4:
                    offset = (data[0] & 15) * 4
                    incoming = data[16:20] == socket.inet_aton(address[0])
                    tagged_error = data[9] == 1 and b'PM_BLOCK_TEST' in data[offset:]
                    reset = data[9] == 6 and len(data) >= offset + 20 and data[offset + 13] & 4
                    if incoming and (tagged_error or reset):
                        self.frames.append((timestamp, data))
                elif ipv6 and source[0].split('%')[0] != address[0].split('%')[0]:
                    protocol = None
                    if len(data) >= 48 and data[:2] == b'\x01\x04' and data[8] >> 4 == 6:
                        protocol = 'icmpv6'
                    elif len(data) >= 20 and data[13] & 4:
                        ports = struct.unpack('!HH', data[:4])
                        if any(46100 <= p < 46200 for p in ports):
                            protocol = 'tcp'
                    if protocol:
                        def tlv(tag, value):
                            return struct.pack('!HH', tag, len(value)) + value
                        name = protocol.encode() + b'\0'
                        name += b'\0' * (-len(name) % 4)
                        meta = tlv(12, name)
                        meta += tlv(22, socket.inet_pton(socket.AF_INET6, source[0].split('%')[0]))
                        meta += tlv(23, socket.inet_pton(socket.AF_INET6, address[0].split('%')[0]))
                        self.pdus.append((timestamp, meta + b'\0\0\0\0' + data))
        self.thread = threading.Thread(target=read)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.s.ioctl(socket.SIO_RCVALL, 0)
        self.s.close()


def expect_error(sock, expected):
    started = time.monotonic()
    try:
        data = sock.recv(65535)
    except OSError as error:
        code = getattr(error, 'winerror', error.errno)
        assert code == expected, repr(error)
        return dict(error=code, elapsed=time.monotonic() - started)
    raise AssertionError(f'expected sender error {expected}, received {data!r}')


def run_packet_cases(peer, sockets, ipv6, local, remote, address, family, result):
    # Both connected and unconnected Windows UDP sockets. First marked
    # datagram receives a userspace Block, later sends exercise the cache.
    for connected in (False, True):
        port = 46100 + int(connected)
        name = 'uo' + str(port)
        peer.call('open', name=name, v6=ipv6, tcp=False, address=remote, port=port)
        client = socket.socket(family, socket.SOCK_DGRAM)
        sockets.append(client)
        client.bind(address(local, port + 50))
        client.settimeout(2)
        target = address(remote, port)
        if connected:
            client.connect(target)
        def send(data):
            return client.send(data) if connected else client.sendto(data, target)
        send(b'PM_ACCEPT_TEST')
        assert peer.call('recv', name=name, udp_server=True, echo=True)['data'] == 'PM_ACCEPT_TEST'
        assert client.recv(128) == b'PM_ACCEPT_TEST'
        errors = []
        for index in range(5):
            tag = f'PM_BLOCK_TEST_{port}_{index}'.encode()
            assert send(tag) == len(tag)
            errors.append(expect_error(client, 10054))
            assert peer.call('recv', name=name, udp_server=True, timeout=.1)['error'] == 'TimeoutError'
        result['cases'].append(dict(protocol='UDP', direction='outbound', connected=connected, local_port=port+50, remote_port=port, errors=errors))
    # Linux sends to a live Windows UDP receiver after one authorized
    # warmup. The receiver never sees a marked packet; Linux gets ECONNREFUSED.
    for index in range(2):
        port = 46120 + index
        name = 'ui' + str(port)
        server = socket.socket(family, socket.SOCK_DGRAM)
        sockets.append(server)
        server.bind(address(local, port))
        server.settimeout(2)
        peer.call('open', name=name, v6=ipv6, tcp=False, address=remote, port=port+20, target=[local, port])
        peer.call('send', name=name, data='PM_ACCEPT_TEST')
        data, source = server.recvfrom(128)
        assert data == b'PM_ACCEPT_TEST'
        server.sendto(data, source)
        assert peer.call('recv', name=name)['data'] == 'PM_ACCEPT_TEST'
        errors = []
        for sequence in range(5):
            error = peer.call('send_error', name=name, data=f'PM_BLOCK_TEST_{port}_{sequence}')
            assert error.get('errno') == 111, error
            errors.append(error)
            server.settimeout(.1)
            try:
                raise AssertionError(('blocked inbound datagram delivered', server.recvfrom(65535)))
            except socket.timeout:
                pass
        result['cases'].append(dict(protocol='UDP', direction='inbound', local_port=port, remote_port=port+20, errors=errors))
    # TCP is established with temporary Accept, not permanently cached
    # permission. A tagged data segment is then rejected at layer 3.
    for direction in ('outbound', 'inbound'):
        for index in range(3):
            port = 46130 + index + (10 if direction == 'inbound' else 0)
            name = 'tcp' + str(port)
            peer.call('open', name=name, v6=ipv6, tcp=True, address=remote, port=port, listen=True)
            client = socket.socket(family, socket.SOCK_STREAM)
            sockets.append(client)
            client.settimeout(2)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.bind(address(local, 0))
            client.connect(address(remote, port))
            peername = name + 'peer'
            peer.call('accept', name=name, peer=peername)
            client.sendall(b'PM_ACCEPT_TEST')
            assert peer.call('recv', name=peername, echo=True)['data'] == 'PM_ACCEPT_TEST'
            assert client.recv(128) == b'PM_ACCEPT_TEST'
            # Drain the warmup's delayed ACK before Block. Otherwise
            # the blocked next send absorbs its piggybacked ACK and the
            # peer legitimately retransmits the earlier accepted echo.
            time.sleep(.3)
            tag = f'PM_BLOCK_TEST_{port}'
            if direction == 'outbound':
                client.sendall(tag.encode())
                error = expect_error(client, 10054)
                assert peer.call('recv', name=peername, timeout=.1)['error'] == 'TimeoutError'
            else:
                error = peer.call('send_error', name=peername, data=tag)
                assert error.get('errno') == 104, error
                client.settimeout(.1)
                try:
                    raise AssertionError(('blocked inbound TCP delivered', client.recv(65535)))
                except socket.timeout:
                    pass
                except ConnectionResetError as received_reset:
                    # Cached Block covers both directions. A delayed
                    # local ACK can itself be rejected after the peer
                    # received the reset; this is not data delivery.
                    assert received_reset.winerror == 10054
                    error['receiver_reset'] = 10054
            result['cases'].append(dict(protocol='TCP', direction=direction, local_port=client.getsockname()[1], remote_port=port, error=error))


def run_ale_inbound_cases(peer, sockets, ipv6, local, remote, address, family, result):
    # No accepted warmup: the very first datagram must be rejected at ALE.
    for index in range(2):
        port, remote_port = 46160 + index, 46170 + index
        name = 'ale_udp' + str(port)
        server = socket.socket(family, socket.SOCK_DGRAM)
        sockets.append(server)
        server.bind(address(local, port))
        server.settimeout(.1)
        peer.call('open', name=name, v6=ipv6, tcp=False, address=remote,
                  port=remote_port, target=[local, port])
        errors = []
        for sequence in range(5):
            error = peer.call('send_error', name=name, data=f'PM_BLOCK_TEST_{port}_{sequence}')
            assert error.get('errno') == 111, error
            errors.append(error)
            try:
                raise AssertionError(('ALE-blocked UDP delivered', server.recvfrom(65535)))
            except socket.timeout:
                pass
        result['cases'].append(dict(protocol='UDP', direction='inbound', local_port=port,
                                    remote_port=remote_port, errors=errors))
    # A live listener rules out the native closed-port reset. Block the SYN at
    # receive/accept and require immediate ECONNREFUSED, not a connect timeout.
    for index in range(3):
        port, remote_port = 46180 + index, 46190 + index
        name = 'ale_tcp' + str(port)
        listener = socket.socket(family, socket.SOCK_STREAM)
        sockets.append(listener)
        listener.bind(address(local, port))
        listener.listen(5)
        listener.settimeout(.1)
        peer.call('open', name=name, v6=ipv6, tcp=True, address=remote, port=remote_port)
        error = peer.call('connect_error', name=name, v6=ipv6, target=[local, port])
        assert error.get('errno') == 111, error
        try:
            accepted, source = listener.accept()
        except socket.timeout:
            pass
        else:
            accepted.close()
            raise AssertionError(('ALE-blocked TCP connection accepted', source))
        result['cases'].append(dict(protocol='TCP', direction='inbound', local_port=port,
                                    remote_port=remote_port, error=error))
    # Unmatched incoming traffic must remain usable while the policy is active.
    for tcp in (False, True):
        port = 46210 + int(tcp)
        name = 'ale_control' + str(port)
        server = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        sockets.append(server)
        server.bind(address(local, port))
        server.settimeout(2)
        if tcp:
            server.listen(5)
        peer.call('open', name=name, v6=ipv6, tcp=tcp, address=remote,
                  port=port + 20, target=[local, port])
        if tcp:
            server, _ = server.accept()
            sockets.append(server)
            server.settimeout(2)
        peer.call('send', name=name, data='PM_ACCEPT_TEST')
        if tcp:
            data = server.recv(128)
            server.sendall(data)
        else:
            data, source = server.recvfrom(128)
            server.sendto(data, source)
        assert data == b'PM_ACCEPT_TEST'
        assert peer.call('recv', name=name)['data'] == 'PM_ACCEPT_TEST'
    result['unmatched_controls_passed'] = ['UDP', 'TCP']


def run(args):
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    ipv6 = args.ipv6
    local = 'fe80::6b94:f2be:6673:bfb8' if ipv6 else '192.168.219.16'
    remote = 'fe80::a00:27ff:fe5f:7b66' if ipv6 else '192.168.219.15'
    def address(ip, port):
        return (ip, port, 0, 20) if ipv6 else (ip, port)
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    console = output / 'console.log'
    command = [str(ROOT / 'kext_client/build/packet_reject_runtime.exe'), '--duration', '65',
               str(ROOT / 'windows_kext/portmaster-kext.sys'), remote]
    result = dict(ipv6=ipv6, mode='ale-inbound' if args.ale_inbound else 'packet', command=command,
                  driver_sha256=hashlib.sha256(Path(command[-2]).read_bytes()).hexdigest(), cases=[])
    if args.ale_inbound:
        command.append('--ale-inbound')
    sockets = []
    peer = raw = capture = None
    failure = None
    with console.open('w') as log, (output / 'dumpcap.log').open('w') as caplog:
        monitor = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 12
            while 'READY' not in console.read_text(errors='replace'):
                assert monitor.poll() is None and time.monotonic() < deadline, console.read_text(errors='replace')
                time.sleep(.05)
            peer = Peer(args)
            capture = subprocess.Popen([str(WIFI / 'dumpcap.exe'), '-i', r'\Device\NPF_{7285F92F-2CB6-4C10-848D-9CBECCCB6875}',
                '-i', r'\Device\NPF_Loopback', '-f', 'icmp or icmp6 or portrange 46100-46199',
                '-a', 'duration:35', '-w', str(output / 'windows.pcapng')], stdout=caplog, stderr=subprocess.STDOUT)
            try:
                raw = RawCapture(address(local, 0), ipv6)
            except OSError as error:
                result['raw_capture_unavailable'] = repr(error)
            time.sleep(1)
            if args.ale_inbound:
                run_ale_inbound_cases(peer, sockets, ipv6, local, remote, address, family, result)
            else:
                run_packet_cases(peer, sockets, ipv6, local, remote, address, family, result)
            time.sleep(.3)
            assert monitor.poll() is None, 'test escaped loaded window'
            result['finished_while_loaded'] = True
        except Exception:
            failure = traceback.format_exc()
            print(failure, flush=True)
        finally:
            if raw:
                raw.close()
                write_pcap(output / 'windows-iplevel.pcap', raw.pdus if ipv6 else raw.frames, 252 if ipv6 else 101)
                result['raw_capture_frames'] = len(raw.pdus if ipv6 else raw.frames)
                result['raw_received'] = raw.received
                result['raw_samples'] = raw.samples
                result['raw_capture_errors'] = raw.errors
            if peer:
                try:
                    frames = peer.call('capture')['frames']
                    write_pcap(output / 'linux-eth0.pcap', frames, 1)
                    result['peer_capture_frames'] = len(frames)
                    peer.close()
                except Exception:
                    failure = failure or traceback.format_exc()
            for s in sockets:
                s.close()
            if capture:
                capture.wait(timeout=40)
            result['monitor_exit'] = monitor.wait(timeout=90)
    result['failure'] = failure
    text = console.read_text(errors='replace')
    result['block_events'] = [line for line in text.splitlines() if 'verdict=Block' in line]
    result['driver_logs'] = [line for line in text.splitlines() if line.startswith(('LOG ', 'ERROR '))]
    if not failure:
        try:
            assert result['monitor_exit'] == 0 and not result['driver_logs'], result
            assert len(result['block_events']) == (13 if args.ale_inbound else 18), result['block_events']
            layer = 4 if args.ale_inbound else 3
            assert all(f'layer={layer} ' in line for line in result['block_events'])
            if args.ale_inbound:
                assert all('direction=1 ' in line for line in result['block_events'])
        except Exception:
            failure = traceback.format_exc()
            print(failure, flush=True)
    result['failure'] = failure
    (output / 'result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k not in ('command', 'block_events')}), flush=True)
    return int(bool(failure) or result['monitor_exit'] != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipv6', action='store_true')
    parser.add_argument('--ale-inbound', action='store_true', help='Block initial incoming ALE authorization, without an accepted warmup')
    parser.add_argument('--key', type=Path, default=Path.home() / '.ssh/id_ed25519_kext')
    parser.add_argument('--output', type=Path, default=Path(__file__).parent / '_out' / ('packet_reject_' + datetime.now().strftime('%Y%m%d_%H%M%S')))
    return run(parser.parse_args())


if __name__ == '__main__':
    raise SystemExit(main())
