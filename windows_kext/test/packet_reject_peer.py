"""Linux peer for test_packet_reject.py; sent through SSH only after monitor startup.

No services, firewall, routes or persistent files are changed. AF_PACKET captures
one eth0 indication per wire frame; captures are decoded by Wireshark on Windows.
"""
import base64
import json
import socket
import struct
import sys
import threading
import time

sockets = {}
frames = []
stop = threading.Event()
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind(('eth0', 0))
raw.settimeout(.1)


def capture():
    while not stop.is_set():
        try:
            frame = raw.recv(65535)
        except socket.timeout:
            continue
        if len(frame) < 34:
            continue
        ether = struct.unpack('!H', frame[12:14])[0]
        if ether == 0x0800:
            proto, offset = frame[23], 14 + (frame[14] & 15) * 4
        elif ether == 0x86dd and len(frame) >= 54:
            proto, offset = frame[20], 54
        else:
            continue
        if proto in (6, 17):
            if len(frame) < offset + 4:
                continue
            ports = struct.unpack('!HH', frame[offset:offset + 4])
            if not any(46100 <= port < 46200 for port in ports):
                continue
        elif proto not in (1, 58):
            continue
        if len(frames) < 10000:
            frames.append((time.time(), base64.b64encode(frame).decode()))


thread = threading.Thread(target=capture)
thread.start()
print(json.dumps({'ready': True}), flush=True)
try:
    for line in sys.stdin:
        command = json.loads(line)
        op = command['op']
        try:
            name = command.get('name', '')
            if op == 'open':
                family = socket.AF_INET6 if command['v6'] else socket.AF_INET
                kind = socket.SOCK_STREAM if command['tcp'] else socket.SOCK_DGRAM
                s = socket.socket(family, kind)
                sockets[name] = s
                s.settimeout(3)
                if kind == socket.SOCK_STREAM:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.bind((command['address'], command['port'], 0, 2) if command['v6'] else (command['address'], command['port']))
                if command.get('listen'):
                    s.listen(5)
                elif 'target' in command:
                    target = command['target']
                    if command['v6']:
                        target = (target[0], target[1], 0, 2)
                    s.connect(tuple(target))
                result = {'bound': s.getsockname()}
            elif op == 'connect_error':
                target = command['target']
                if command['v6']:
                    target = (target[0], target[1], 0, 2)
                try:
                    sockets[name].connect(tuple(target))
                    result = {'connected': True}
                except OSError as error:
                    result = {'errno': error.errno, 'error': type(error).__name__}
            elif op == 'accept':
                s, address = sockets[name].accept()
                s.settimeout(3)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sockets[command['peer']] = s
                result = {'accepted': address}
            elif op == 'send':
                data = command['data'].encode()
                sockets[name].sendall(data)
                result = {'sent': len(data)}
            elif op == 'recv':
                s = sockets[name]
                s.settimeout(command.get('timeout', 3))
                try:
                    if command.get('udp_server'):
                        data, source = s.recvfrom(65535)
                        if command.get('echo'):
                            s.sendto(data, source)
                    else:
                        data = s.recv(65535)
                        if command.get('echo'):
                            s.sendall(data)
                    result = {'data': data.decode(errors='replace')}
                except OSError as error:
                    result = {'errno': error.errno, 'error': type(error).__name__}
            elif op == 'send_error':
                s = sockets[name]
                s.settimeout(2)
                s.sendall(command['data'].encode())
                try:
                    data = s.recv(65535)
                    result = {'data': data.decode(errors='replace')}
                except OSError as error:
                    result = {'errno': error.errno, 'error': type(error).__name__}
            elif op == 'close':
                sockets.pop(name).close()
                result = {'closed': name}
            elif op == 'capture':
                result = {'frames': list(frames)}
            elif op == 'quit':
                print(json.dumps({'quit': True}), flush=True)
                break
            else:
                raise ValueError(op)
            print(json.dumps(result), flush=True)
        except Exception as error:
            print(json.dumps({'fatal': repr(error)}), flush=True)
finally:
    stop.set()
    thread.join(2)
    raw.close()
    for s in sockets.values():
        s.close()
