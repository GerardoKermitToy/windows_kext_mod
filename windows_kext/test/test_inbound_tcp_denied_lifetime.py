"""Immediate inbound TCP/UDP ALE denial regression against 192.168.219.15.

Require one END per denied CONN while the receiving sockets remain open and before
30-second periodic cleanup. Exercise repeated tuples and accepted TCP/UDP controls.
The bounded monitor owns driver load/unload; SSH starts only after it is ready.
"""
import argparse
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import traceback

from monitor_window import start_monitor, wait_for_cleanup
from test_packet_reject import Peer
from test_tcp_rst_closure import owners

ROOT = Path(__file__).resolve().parents[2]
DENIED_PORTS = (46180, 46182, 46184)
CONN = re.compile(
    r'\[CONN v[46]\] id=(?P<id>\d+) pid=(?P<pid>\d+) (?:tid=\d+ )?(?P<direction>\w+) '
    r'proto=(?P<protocol>6|17)\((?:TCP|UDP)\) layer=(?P<layer>\d+)\([^)]*\)\r?\n'
    r'\s+(?P<local>\S+):(?P<lp>\d+) -> (?P<remote>\S+):(?P<rp>\d+)\s+payload=\d+ bytes\r?\n'
    r'(?:\s+compartment_id=\d+(?: condition_flags=0x[0-9a-fA-F]+)? interface_index=\d+ sub_interface_index=\d+\r?\n)?'
    r'\s+payload: (?P<payload>[0-9a-f]+|\(none\))\r?\n\s+-> verdict (?P<verdict>\w+) sent'
)
END = re.compile(
    r'\[END\s+v[46]\] pid=(?P<pid>\d+) (?P<direction>\w+) proto=(?P<protocol>6|17)\((?:TCP|UDP)\) '
    r'(?P<local>\S+):(?P<lp>\d+) -> (?P<remote>\S+):(?P<rp>\d+)'
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verdict', choices=('drop', 'block', 'permanent-drop', 'permanent-block'), required=True)
    parser.add_argument('--protocol', choices=('tcp', 'udp'), default='tcp')
    parser.add_argument('--ipv6', action='store_true')
    parser.add_argument('--local')
    parser.add_argument('--remote')
    parser.add_argument('--key', type=Path, default=Path.home() / '.ssh/id_ed25519_kext')
    parser.add_argument('--driver', type=Path, default=ROOT / 'windows_kext/portmaster-kext.sys')
    parser.add_argument('--monitor', type=Path, default=ROOT / 'kext_client/build/kext_monitor.exe')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Windows Administrator session required')
    local = args.local or ('fe80::6b94:f2be:6673:bfb8%20' if args.ipv6 else '192.168.219.16')
    remote = args.remote or ('fe80::a00:27ff:fe5f:7b66' if args.ipv6 else '192.168.219.15')
    family = socket.AF_INET6 if args.ipv6 else socket.AF_INET
    wire_local = local.split('%')[0]
    scoped = f'[{remote}]:46190' if args.ipv6 else f'{remote}:46190'
    tcp = args.protocol == 'tcp'
    protocol = '6' if tcp else '17'
    existing = owners()
    if existing:
        raise RuntimeError('refusing to interfere with driver owner: ' + existing)
    args.output.mkdir(parents=True, exist_ok=False)
    records, console = args.output / 'records.log', args.output / 'console.log'
    result = dict(started=datetime.now().astimezone().isoformat(), verdict=args.verdict,
                  protocol=args.protocol, ipv6=args.ipv6,
                  driver_sha256=hashlib.sha256(args.driver.read_bytes()).hexdigest(),
                  observations=[], attempts=[], failure=None)
    sockets, peer, monitor = [], None, None
    failure = None
    started = time.monotonic()

    def address(port):
        return (wire_local, port, 0, int(local.split('%')[1])) if args.ipv6 else (local, port)

    def text():
        return records.read_text(encoding='utf-8', errors='replace') if records.exists() else ''

    def target(event, port=None):
        return (event['direction'] == 'inbound' and event['protocol'] == protocol
                and int(event['lp']) in ((port,) if port is not None else DENIED_PORTS)
                and int(event['rp']) == 46190 and int(event['pid']) == os.getpid()
                and ipaddress.ip_address(event['remote']) == ipaddress.ip_address(remote))

    def wait_for(predicate, message, timeout=2):
        deadline = time.monotonic() + timeout
        while not predicate():
            assert monitor.poll() is None, 'monitor exited before observation'
            assert time.monotonic() < deadline, message + '\n' + text()[-8000:]
            time.sleep(.025)

    def snapshot(phase):
        data = text()
        value = dict(phase=phase, elapsed=time.monotonic() - started,
                     denied_connections=sum(target(m) for m in CONN.finditer(data)),
                     denied_ends=sum(target(m) for m in END.finditer(data)))
        for name, pattern in (
            ('connection_cache', r'Connection cache: IPv4 (\d+) entries, IPv6 (\d+) entries'),
            ('tcp_endpoints', r'TCP endpoint cache: (\d+) entries, (\d+) pending closures'),
            ('udp_endpoints', r'UDP endpoint cache: (\d+) endpoints, (\d+) peers'),
            ('udp_flows', r'UDP flow cache: (\d+) entries, (\d+) callbacks in progress'),
            ('packet_cache', r'Packet cache: (\d+) entries'),
        ):
            matches = re.findall(pattern, data)
            value[name] = matches[-1] if matches else None
        result['observations'].append(value)
        print(json.dumps(value), flush=True)

    def open_control(name, tcp_control, port):
        for _ in range(4):
            bound = peer.call('open', name=name, v6=args.ipv6, tcp=tcp_control,
                              address=remote, port=0)['bound']
            if bound[1] != 46190:
                break
            peer.call('close', name=name)
        else:
            raise AssertionError('no control port outside the denied scope')
        assert peer.call('connect_error', name=name, v6=args.ipv6,
                         target=[wire_local, port]).get('connected')

    try:
        for port in (*DENIED_PORTS, 46181):
            server = socket.socket(family, socket.SOCK_STREAM if tcp or port == 46181 else socket.SOCK_DGRAM)
            sockets.append(server)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            server.bind(address(port))
            if tcp or port == 46181:
                server.listen(8)
            server.settimeout(.15)
        command = [str(args.monitor.resolve()), '--duration', '26', '--poll', '100',
                   '--timestamps', '--memory-stats', '--no-bandwidth', '--payload',
                   '--no-inbound-udp-pid-fallback',
                   '--filter-ip', remote, '--verdict', args.verdict, '--match', scoped,
                   '--out', str(records.resolve()), str(args.driver.resolve())]
        result['command'] = command
        with console.open('w', encoding='utf-8') as output:
            monitor = start_monitor(command, stdout=output, stderr=subprocess.STDOUT)
        ready_deadline = time.monotonic() + 10
        while 'Running for 26 second(s)' not in console.read_text(errors='replace'):
            assert monitor.poll() is None and time.monotonic() < ready_deadline, console.read_text(errors='replace')
            time.sleep(.05)
        peer = Peer(args)
        open_control('control', True, 46181)
        control, _ = sockets[3].accept()
        sockets.append(control)
        control.settimeout(2)
        if not tcp:
            open_control('shared-udp-control', False, DENIED_PORTS[0])
            peer.call('send', name='shared-udp-control', data='shared-before')
            assert sockets[0].recvfrom(128)[0] == b'shared-before'
        time.sleep(.3)
        snapshot('controls-established')
        # Repeat the first exact tuple while its listener/receiver stays open.
        for index, port in enumerate((*DENIED_PORTS, DENIED_PORTS[0])):
            before = sum(target(m, port) for m in CONN.finditer(text()))
            name = f'denied-{index}'
            peer.call('open', name=name, v6=args.ipv6, tcp=tcp, address=remote, port=46190,
                      **({} if tcp else {'target': [wire_local, port]}))
            reply = (peer.call('connect_error', name=name, v6=args.ipv6, target=[wire_local, port])
                     if tcp else peer.call('send_error', name=name, data=f'PM_DENIED_{index}'))
            assert not reply.get('connected') and 'data' not in reply, reply
            if args.verdict == 'block':
                assert reply.get('errno') == 111, reply
            elif args.verdict in ('drop', 'permanent-drop'):
                assert reply.get('error') == 'TimeoutError', reply
            result['attempts'].append(dict(local_port=port, remote_port=46190, result=reply))
            def ended_now():
                data = text()
                connections = [m for m in CONN.finditer(data) if target(m, port)]
                ends = [m for m in END.finditer(data) if target(m, port)]
                return len(connections) > before and len(ends) == len(connections)
            wait_for(ended_now, 'END not received immediately while both sockets remain open')
            assert time.monotonic() - started < 25, 'test reached periodic cleanup window'
            snapshot(f'immediate-end-{index}-both-sockets-open')
            peer.call('close', name=name)
            try:
                received = sockets[DENIED_PORTS.index(port)].accept() if tcp else sockets[DENIED_PORTS.index(port)].recvfrom(128)
            except socket.timeout:
                pass
            else:
                if tcp:
                    received[0].close()
                raise AssertionError(('denied traffic delivered', received))
        peer.call('send', name='control', data='lifetime-control')
        assert control.recv(64) == b'lifetime-control'
        control.sendall(b'control-alive')
        assert peer.call('recv', name='control')['data'] == 'control-alive'
        if not tcp:
            peer.call('send', name='shared-udp-control', data='shared-after')
            data, source = sockets[0].recvfrom(128)
            assert data == b'shared-after'
            sockets[0].sendto(b'shared-alive', source)
            assert peer.call('recv', name='shared-udp-control')['data'] == 'shared-alive'
            result['shared_udp_control_passed'] = True
        result['control_passed'] = True
        data = text()
        initial = [m for m in CONN.finditer(data) if target(m)]
        ended = [m for m in END.finditer(data) if target(m)]
        expected = {'drop': 'Drop', 'block': 'Block', 'permanent-drop': 'PermanentDrop',
                    'permanent-block': 'PermanentBlock'}[args.verdict]
        assert len(initial) >= 4 and len(initial) == len(ended)
        assert all(m['layer'] == '4' and m['verdict'] == expected for m in initial)
        for port in DENIED_PORTS:
            requests = [m for m in initial if int(m['lp']) == port]
            ends = [m for m in ended if int(m['lp']) == port]
            assert len(requests) == len(ends) and requests
            for i, (request, end) in enumerate(zip(requests, ends)):
                assert request.end() < end.start(), 'END preceded CONN'
                if i + 1 < len(requests):
                    assert end.end() < requests[i + 1].start(), 'replacement CONN preceded old END'
        result['initial_ale_events'] = [m.groupdict() for m in initial]
        result['immediate_end_count'] = len(ended)
        result['validated_before_seconds'] = time.monotonic() - started
        result['denied_ends_before_close'] = len(ended)
    except Exception:
        failure = traceback.format_exc()
    finally:
        if peer is not None:
            try:
                peer.close()
            except Exception:
                failure = failure or traceback.format_exc()
        for sock in sockets:
            sock.close()
        if monitor is not None:
            try:
                result['monitor_exit'] = wait_for_cleanup(monitor, timeout=45)
                assert result['monitor_exit'] == 0
                assert not owners(), 'monitor/service did not unload'
                ends_after_close = sum(target(m) for m in END.finditer(text()))
                if 'denied_ends_before_close' in result:
                    assert ends_after_close == result['denied_ends_before_close'], 'duplicate END on socket close'
            except Exception:
                failure = failure or traceback.format_exc()
        result['failure'] = failure
        (args.output / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(dict(failure=failure, output=str(args.output))), flush=True)
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
