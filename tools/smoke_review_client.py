"""Real lower-UID CLI and desktop review inspection in an authorized Linux lab.
No elevation, installation, network access or firewall mutation.
Requires an already-root runtime, Xvfb, Tk and psutil for the GUI case.
"""
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
from ipaddress import ip_network
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import RangeRecord


def main():
    if not hasattr(socket, 'SO_PEERCRED') or os.geteuid() != 0:
        raise SystemExit('requires already-authorized root Linux lab')
    uid = gid = 65534
    net = ip_network('8.8.8.0/24')
    plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                      essential=['1.1.1.1'], lease_seconds=5)
    with tempfile.TemporaryDirectory(prefix='ns-m08-review-', dir='/run') as directory:
        os.chown(directory, 0, gid); os.chmod(directory, 0o750)
        path = Path(directory, 'approved-plan.json')
        path.write_bytes(encode_plan(plan)); path.chmod(0o600)
        service = [sys.executable, '-m', 'nyx_sentinel.review_service', '--directory', directory,
                   '--service-uid', '0', '--client-uid', str(uid), '--client-gid', str(gid),
                   '--approve-digest', plan.digest, '--lifetime', '30']
        cli = [sys.executable, '-m', 'nyx_sentinel', 'review-client', '--review-directory', directory,
               '--service-uid', '0', '--client-gid', str(gid), '--approve-digest', plan.digest]
        with tempfile.TemporaryDirectory(prefix='ns-m08-home-') as home:
            os.chown(home, uid, gid)
            env = {**os.environ, 'HOME': home, 'XDG_DATA_HOME': home, 'XDG_CONFIG_HOME': home,
                   'PYTHONPATH': str(Path.cwd()), 'PYTHONDONTWRITEBYTECODE': '1'}
            p = subprocess.Popen(service, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                assert select.select([p.stdout], [], [], 5)[0], 'readiness timeout'
                assert p.stdout.readline().strip() == 'REVIEW_SERVICE_READY_INACTIVE'
                def child(args, child_uid=uid):
                    return subprocess.run(args, user=child_uid, group=gid, extra_groups=[], env=env,
                                          timeout=10, capture_output=True, text=True)
                denied = child(cli, 65533)
                assert denied.returncode == 2 and not denied.stdout, denied
                print('PASS: unauthorized CLI UID refused; no metadata')
                wrong = cli.copy(); wrong[-1] = 'a' * 64
                refused = child(wrong + ['--exercise-review'])
                assert refused.returncode == 2 and not refused.stdout, refused
                print('PASS: wrong approved digest refused before review')
                status = child(cli)
                assert status.returncode == 0, status
                obj = json.loads(status.stdout)
                assert obj['state'] == 'READY_FOR_REVIEW' and obj['firewall_active'] is False and 'challenge' not in obj
                print('PASS: authorized lower-UID CLI authenticated inactive status; nonce not exposed')
                gui_code = '''import sys, time, tkinter as tk
from nyx_sentinel.gui import Dashboard
from nyx_sentinel.review_client import ReviewEndpoint
root = tk.Tk()
d = Dashboard(root, review_endpoint=ReviewEndpoint(sys.argv[1], 0, 65534, sys.argv[2]))
d._navigate('about'); root.update()
assert 'No connection attempted' in d.review_status.get()
d.review_button.invoke()
# Navigate and switch theme while the bounded worker is outstanding.
d._navigate('overview'); d._toggle_theme(); d._navigate('about')
end = time.monotonic() + 4
while d.review_busy and time.monotonic() < end:
    root.update(); time.sleep(.02)
assert not d.review_busy and 'SHA-256 matched' in d.review_status.get(), d.review_status.get()
assert 'No approval' in d.review_status.get()
assert d.review_button.cget('state') == 'normal'
d.exit()
print('PASS: explicit lower-UID desktop inspection authenticated service across navigation/theme rebuild')
'''
                gui = child(['xvfb-run', '-a', sys.executable, '-c', gui_code, directory, plan.digest])
                assert gui.returncode == 0, gui
                print(gui.stdout.strip())
                reviewed = child(cli + ['--exercise-review'])
                assert reviewed.returncode == 0, reviewed
                obj = json.loads(reviewed.stdout)
                assert obj['state'] == 'CANCELLED' and obj['traffic_verified'] is False
                print('PASS: one-shot reviewed digest then acknowledged cancellation over real service')
                out, _ = p.communicate(timeout=5)
                assert p.returncode == 0 and 'REVIEW_SERVICE_CLOSED CANCELLED' in out, out
                assert not (Path(directory) / 'review.sock').exists()
                print('PASS: service exited and owned socket removed; no firewall actions')
            finally:
                if p.poll() is None:
                    p.kill(); p.communicate(timeout=5)
    print('6/6 actual cross-UID client/service smoke checks passed.')


if __name__ == '__main__':
    main()
