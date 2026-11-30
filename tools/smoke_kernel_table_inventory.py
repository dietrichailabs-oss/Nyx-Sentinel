"""Real read-only kernel inventory smoke, no nft or firewall mutation."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CMD = [sys.executable, '-m', 'native.linux.kernel_table_inventory', '--read-only-lab']


def main():
    if len(sys.argv) != 3 or os.readlink('/proc/self/ns/net') == sys.argv[1] or os.readlink('/proc/self/ns/user') == sys.argv[2]:
        raise RuntimeError('private user and network namespaces required')
    mapping = Path('/proc/self/uid_map').read_text().split()
    if len(mapping) != 3 or mapping[0] != '0' or mapping[2] != '1':
        raise RuntimeError('single-ID mapping required')
    links = json.loads(subprocess.check_output(['/usr/sbin/ip','-j','link','show'],text=True,timeout=5))
    if [link['ifname'] for link in links] != ['lo']:
        raise RuntimeError('fresh loopback-only namespace required')
    print('Private namespace verified:', os.readlink('/proc/self/ns/net'), flush=True)
    def read():
        p = subprocess.run(CMD, cwd=ROOT, capture_output=True, text=True, timeout=5)
        assert p.returncode == 0 and not p.stderr and json.loads(p.stdout) == {'status':'READ_ONLY_TABLE_INVENTORY','tables':[]}, p
    read(); print('PASS actual kernel empty table dump', flush=True)
    read(); print('PASS independent second process empty dump', flush=True)
    # A worker dying does not imply the network namespace disappeared. The
    # supervisor can still observe the original namespace after reaping it.
    child = subprocess.Popen([sys.executable,'-u','-c','import time; print("READY",flush=True); time.sleep(20)'],stdout=subprocess.PIPE,text=True)
    try:
        import select
        assert select.select([child.stdout],[],[],3)[0] and child.stdout.readline() == 'READY\n'
        assert os.readlink(f'/proc/{child.pid}/ns/net') == os.readlink('/proc/self/ns/net')
        child.kill(); assert child.wait(timeout=3) == -signal.SIGKILL
        read(); print('PASS independent empty inventory after real child SIGKILL and reap (no rules installed)',flush=True)
    finally:
        if child.poll() is None:
            child.kill(); child.wait(timeout=3)
        child.stdout.close()
    p = subprocess.run(['/usr/bin/setpriv','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',*CMD],cwd=ROOT,capture_output=True,text=True,timeout=5)
    assert p.returncode == 2 and not p.stdout and p.stderr.startswith('KERNEL_INVENTORY_STOP:'), p
    print('PASS kernel access refusal is not empty success',flush=True)
    print('4/4 read-only native kernel cases PASS; nonempty table and enforcement NOT RUN')

if __name__ == '__main__':
    main()
