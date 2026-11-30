"""Bounded, explainable passive observations; never infer attacks or firewall decisions."""
from __future__ import annotations
from collections import deque, defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
import time


@dataclass(frozen=True, slots=True)
class FrequencyIndicator:
    address: str
    count: int
    window_seconds: int

    @property
    def label(self) -> str:
        return f"{self.count} newly observed sockets / {self.window_seconds}s (frequency only)"


class FrequencyTracker:
    """Tracks new socket identities, not packets, attempts, or scan events.

    First successful snapshot establishes a baseline, not a burst. Reset after
    permission failures, pause, or truncated snapshots to avoid false bursts.
    """
    def __init__(self, *, threshold=20, window_seconds=60, max_events=20_000):
        if type(threshold) is not int or not 2 <= threshold <= 1000:
            raise ValueError('threshold must be 2..1000')
        if type(window_seconds) is not int or not 10 <= window_seconds <= 3600:
            raise ValueError('window must be 10..3600 seconds')
        if type(max_events) is not int or not threshold <= max_events <= 100_000:
            raise ValueError('invalid event ceiling')
        self.threshold, self.window, self.limit = threshold, window_seconds, max_events
        self.reset()

    def reset(self):
        self._previous = None
        self._events = deque()
        self._last = None

    @staticmethod
    def _key(obs):
        return (obs.family, obs.protocol, obs.local_ip, obs.local_port,
                obs.remote_ip, obs.remote_port, obs.pid)

    def update(self, observations, *, now=None, complete=True):
        now = time.monotonic() if now is None else now
        if not complete or (self._last is not None and now < self._last):
            self.reset()
            return {}
        self._last = now
        current = set()
        for obs in observations:
            if len(current) >= self.limit:
                self.reset()
                return {}
            if not obs.remote_ip or obs.state in ('LISTEN', 'NONE') and obs.protocol == 'TCP':
                continue
            try:
                address = ip_address(obs.remote_ip.split('%', 1)[0])
                if not address.is_global or address.is_multicast:
                    continue
            except ValueError:
                continue
            current.add(self._key(obs))
        if self._previous is None:
            self._previous = current
            return {}
        while self._events and self._events[0][0] <= now - self.window:
            self._events.popleft()
        new = current - self._previous
        self._previous = current
        if len(self._events) + len(new) > self.limit:
            self.reset()
            return {}
        for key in new:
            self._events.append((now, key[4]))
        counts = defaultdict(int)
        for _, address in self._events:
            counts[address] += 1
        return {ip: FrequencyIndicator(ip, count, self.window) for ip, count in counts.items()
                if count >= self.threshold}
