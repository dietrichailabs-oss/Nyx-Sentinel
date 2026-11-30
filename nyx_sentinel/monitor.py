"""Passive connection snapshots using OS interfaces exposed by psutil.

Snapshots do NOT prove an attack, a new SYN, a firewall decision, or the
actual time a connection was created. Observe only; never capture payloads.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import socket


@dataclass(frozen=True, slots=True)
class ConnectionObservation:
    observed_utc: str
    family: str
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: int | None
    classification: str = "observed only; not verified blocked"


def collect_connections() -> list[ConnectionObservation]:
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError("Install psutil with 'python -m pip install psutil' for live observations") from exc
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    observations = []
    try:
        network = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError) as exc:
        raise RuntimeError("OS denied process-wide connection enumeration") from exc
    for conn in network:
        if not conn.laddr:
            continue
        family = "IPv4" if conn.family == socket.AF_INET else "IPv6"
        proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        local_ip, local_port = str(conn.laddr.ip), int(conn.laddr.port)
        remote_ip = str(conn.raddr.ip) if conn.raddr else ""
        remote_port = int(conn.raddr.port) if conn.raddr else 0
        observations.append(ConnectionObservation(stamp, family, proto, local_ip,
                                                   local_port, remote_ip, remote_port,
                                                   str(conn.status), conn.pid))
    return observations
