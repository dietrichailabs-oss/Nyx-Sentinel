# Main PC inbound pilot

This separate helper permits the first narrow blocking trial on an internet-connected Main PC. It does not turn on country blocking or monitor internet-wide unsolicited traffic. It adds no system-wide rule. The only rule it can install is one inbound TCP/IPv4 WFP filter matching all five of these fields: this exact executable's Windows application ID, Main's exact private IPv4, your peer's exact private IPv4, local port 47836, and TCP. It does not change Windows Firewall profiles, routes, Defender settings or Sentinel desktop mode. The filter is dynamic, is removed when its WFP session closes, and has a 30-second in-process lease. Ctrl+C requests an early stop. Only a separate WFP session checking both owned keys absent produces CLEANUP_CONFIRMED.

## Setup and pass/fail

1. Keep Main’s internet up. Use a second device you control on the same LAN. Do not configure internet port forwarding. Verify the EXE hash against the private package receipt before launch. Keep the executable at the same path for all runs. Use a console already open on Main for recovery.
2. Run `nyx-sentinel-inbound-pilot.exe --check MAIN_IP PEER_IP` from a normal terminal. This validates inputs and the local address without adding a rule. The peer sends only a synthetic nonce that you choose for each phase. Record terminal outcomes, not other users’ traffic.
3. On Main use a normal terminal to start `nyx-sentinel-inbound-pilot.exe --listen MAIN_IP PEER_IP NONCE`. The nonce must be 32 fresh lowercase hexadecimal characters. After READY, run the sender below from the peer with the same nonce. Require DELIVERED. If the baseline fails, stop. Do not disable Defender/Windows Firewall, approve a broad access prompt, or infer a block from baseline failure. Existing host policy may reject the listener.
4. To apply the deliberate trial, use a separate administrator terminal on Main for `nyx-sentinel-inbound-pilot.exe --block MAIN_IP PEER_IP`. Wait for ACTIVE, then repeat listener and sender immediately with a fresh nonce and a fresh TCP connection while the lease is active. Expect NO_DELIVERY in the listener. Independently confirm a fresh normal internet request succeeds on Main during the lease. A timeout alone is not a verdict. If Windows already records WFP connection blocks, match Security Event 5157's run-time filter ID, direction, timestamp and endpoints to this trial. Do not enable global auditing for this initial check.
5. After CLEANUP_CONFIRMED, repeat the listener and sender with a fresh nonce. Require DELIVERED. If cleanup is not confirmed or the after-test fails, stop and retain the output. Do not flush unrelated rules. Report the three delivery outcomes, the unrelated internet check and whether a matching Windows drop event was observed. If no matching event is available, label results as controlled before/during/after behavior, not an OS-attributed event.

## Send one test payload from the peer

Set peer_ip to the peer's own private IPv4, main_ip to Main's private IPv4, and nonce to the listener’s exact nonce. Run with Python 3 on the peer. No internet endpoint is needed.

```python
import socket
peer_ip = "PEER_IP"
main_ip = "MAIN_IP"
nonce = "SAME_NONCE_AS_LISTENER"
with socket.create_connection((main_ip, 47836), timeout=3, source_address=(peer_ip, 0)) as s:
    s.sendall(("NYX-WFP-PROBE/1 " + nonce).encode("ascii"))
```

The packaged hosted self-test never opens the WFP engine. It does not prove a live block. Scope this helper to the controlled pilot only. Country-wide rules, IPv6 and production enforcement are separate.
