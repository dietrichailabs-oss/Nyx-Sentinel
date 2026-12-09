"""Send or receive one explicitly addressed synthetic flow in an isolated lab.

No route, firewall, service or privilege changes. A sender's success is not
delivery evidence. Run the receiver first, on the separate test peer.
"""
import argparse
from ipaddress import ip_address
import json
import re
import socket
import time


def endpoint(value):
    if "%" in value:
        raise ValueError("use an address without a scope ID")
    address = ip_address(value)
    if (address.is_unspecified or address.is_multicast or address.is_link_local
            or getattr(address, "ipv4_mapped", None) is not None
            or value == "255.255.255.255"):
        raise ValueError("explicit unicast endpoint required")
    return address


def probe(role, protocol, local, peer, port, nonce, timeout, ready=lambda: None):
    local, peer = endpoint(local), endpoint(peer)
    if (role not in ("send", "receive") or protocol not in ("tcp", "udp")
            or local.version != peer.version or local.is_loopback != peer.is_loopback
            or type(port) is not int or not 1024 <= port <= 65535
            or not re.fullmatch(r"[a-f0-9]{32}", nonce) or not 1 <= timeout <= 20):
        raise ValueError("invalid bounded probe inputs")
    expected = b"NYX-WFP-PROBE/1 " + nonce.encode("ascii")
    family = socket.AF_INET if local.version == 4 else socket.AF_INET6
    stream = protocol == "tcp"
    with socket.socket(family, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as sock:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if role == "receive" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((str(local), port if role == "receive" else 0))
        sock.settimeout(timeout)
        if role == "send":
            try:
                if stream:
                    sock.connect((str(peer), port))
                    sock.sendall(expected)
                elif sock.sendto(expected, (str(peer), port)) != len(expected):
                    return "INCONCLUSIVE"
            except TimeoutError:
                return "SEND_TIMEOUT"
            return "SENT"
        if stream:
            sock.listen(1)
        ready()
        accepted = False
        try:
            if not stream:
                data, source = sock.recvfrom(len(expected) + 1)
            else:
                deadline = time.monotonic() + timeout
                conn, source = sock.accept()
                accepted = True
                with conn:
                    data = bytearray()
                    while len(data) <= len(expected):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return "INCONCLUSIVE"
                        conn.settimeout(remaining)
                        part = conn.recv(len(expected) + 1 - len(data))
                        if not part:
                            break
                        data.extend(part)
        except TimeoutError:
            return "INCONCLUSIVE" if accepted else "NO_DELIVERY"
        return "DELIVERED" if ip_address(source[0]) == peer and data == expected else "INCONCLUSIVE"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("send", "receive"))
    parser.add_argument("protocol", choices=("tcp", "udp"))
    parser.add_argument("--local", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--nonce", required=True, help="fresh 32-character lowercase hex for this probe")
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--isolated-lab", action="store_true", required=True)
    args = parser.parse_args()
    def report(state):
        print(json.dumps({"state": state, "role": args.role, "protocol": args.protocol,
                          "nonce": args.nonce}), flush=True)
    try:
        state = probe(args.role, args.protocol, args.local, args.peer, args.port,
                      args.nonce, args.timeout, ready=lambda: report("READY"))
    except (ValueError, OSError) as exc:
        print(json.dumps({"state": "INCONCLUSIVE", "error": type(exc).__name__}), flush=True)
        return 2
    report(state)
    return 0 if state in ("SENT", "DELIVERED") else 2


if __name__ == "__main__":
    raise SystemExit(main())
