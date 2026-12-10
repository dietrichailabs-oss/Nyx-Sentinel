"""Exercise the actual dashboard with a simulated worker and framed local transport.

No SYSTEM service, named pipe, WFP helper, or firewall configuration is opened.
"""
from contextlib import contextmanager
import socket
from threading import Thread
from time import monotonic, sleep
import tkinter as tk
from unittest.mock import patch

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.gui import Dashboard
from nyx_sentinel.ranges import parse_list
from nyx_sentinel.windows_country_desktop import WindowsCountryApproval, serve_session


class Sleeve:
    def __init__(self, sock):
        self.recv = sock.recv
        self.sendall = sock.sendall


class SimulatedWorker:
    def __init__(self):
        self.cleaned = False

    def committed(self):
        return True

    def finished(self):
        return False

    def finish(self):
        self.cleaned = True


def await_state(root, app, expected):
    end = monotonic() + 5
    while monotonic() < end:
        root.update()
        if app.native_trial.state == expected:
            return app.native_status.get()
        sleep(0.01)
    raise RuntimeError(f'expected UI state {expected}, got {app.native_trial.state}')


def main():
    plan = build_plan(parse_list(b'8.8.8.0/24'), essential=['8.8.8.8/32'])
    approval = WindowsCountryApproval('test', plan.digest, plan.prefix_count, plan.lease_seconds)
    worker = SimulatedWorker()
    errors = []

    @contextmanager
    def connect(_sid, *, country_lab):
        assert country_lab is True
        c, s = socket.socketpair()
        with c, s:
            c.settimeout(4)
            s.settimeout(4)
            def server():
                try:
                    serve_session(Sleeve(s), plan, lambda: worker)
                except Exception as exc:
                    errors.append(exc)
            thread = Thread(target=server, daemon=True)
            thread.start()
            try:
                yield Sleeve(c)
            finally:
                c.shutdown(socket.SHUT_RDWR)
                thread.join(5)
                assert not thread.is_alive()

    root = tk.Tk()
    root.withdraw()
    try:
        # Keep ordinary socket monitoring out of the acceptance fixture.
        with patch.object(Dashboard, '_schedule'), patch('nyx_sentinel.gui.messagebox.askyesno', return_value=True), \
                patch('nyx_sentinel.windows_country_desktop.winpipe.connect', connect):
            window = Dashboard(root, windows_lab=approval)
            assert window.page == 'native'
            assert window.native_trial.title == 'Isolated Windows country blocking'
            window.native_apply_button.invoke()
            assert await_state(root, window, 'ACTIVE').startswith('Active.')
            assert window.stat_blocks.get() == '—'  # installed is not packet-proof
            window.native_stop_button.invoke()
            assert await_state(root, window, 'OFF_CONFIRMED').startswith('Off.')
            assert worker.cleaned and not errors
            assert str(window.native_apply_button.cget('state')) == 'disabled'
            window.exit()
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    print('WINDOWS_DASHBOARD_APPLY_STOP_SIMULATED_WORKER_PASS; FIREWALL_NOT_RUN')


if __name__ == '__main__':
    main()
