"""Linux controlled AF_UNIX smoke; drops child privilege, never elevates.
Requires an already-root test container with permission to setuid; no firewall
or network namespace changes. Run from source root as trusted operator only.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
from ipaddress import ip_network
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.service_admission import ReviewSession, linux_peer_uid, serve_review_connection

CHILD = '''import socket, struct, sys, json
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(3); s.connect(sys.argv[1])
r=b'{"op":"status"}'; s.sendall(struct.pack('!I',len(r))+r)
data=s.recv(4)
if not data: print('NO_REPLY'); sys.exit(0)
n,=struct.unpack('!I',data); out=b''
while len(out)<n:
 c=s.recv(n-len(out)); assert c; out+=c
print(json.loads(out)['state'])
'''

def main():
    if os.geteuid() != 0 or not hasattr(socket,'SO_PEERCRED'):
        raise SystemExit('NOT_RUN: requires preexisting root Linux test context')
    n=ip_network('8.8.8.0/24')
    plan=build_plan([RangeRecord(int(n.network_address),int(n.broadcast_address),4)], essential=['1.1.1.1'], lease_seconds=5)
    # Broad access here is intentional for an ephemeral synthetic negative test;
    # production listener directory/socket ACLs are a separate required gate.
    with tempfile.TemporaryDirectory(prefix='nyx-review-smoke-') as temp:
        os.chmod(temp,0o755)
        path=str(Path(temp)/'review.sock')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(path); os.chmod(path,0o666); listener.listen(1); listener.settimeout(3)
            for allowed,expected in ((65534,'READY_FOR_REVIEW'),(0,'NO_REPLY')):
                child=subprocess.Popen([sys.executable,'-c',CHILD,path], user=65534, group=65534, extra_groups=[], stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    conn,_=listener.accept(); uid=linux_peer_uid(conn); assert uid==65534
                    session=ReviewSession(plan,authorized_uid=allowed)
                    thread=threading.Thread(target=serve_review_connection,args=(conn,session),daemon=True); thread.start()
                    out,err=child.communicate(timeout=5); thread.join(4)
                    assert not thread.is_alive() and child.returncode==0 and out.strip()==expected,(out,err)
                    print(f'PASS peer_uid={uid} configured_uid={allowed} result={expected}')
                finally:
                    if child.poll() is None: child.kill(); child.wait()
    print('No firewall or elevation operation performed.')

if __name__=='__main__': main()
