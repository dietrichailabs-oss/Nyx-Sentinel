# Automatic outbound pilot

Extract the full private bundle on both PCs. Double-click `Start-Little-Bro.cmd` on Little Bro and leave its window at PEER_READY. Then double-click `Run-Main.cmd` on Main and accept the Windows administrator prompt. No address entry or timing is needed. The launchers are generated for the previously tested LAN addresses. If an address has changed, stop and regenerate the launchers. The executable is unsigned. Do not bypass an unexpected Windows security warning.

Little Bro listens temporarily on TCP 47836 (test) and 47837 (control), on its exact LAN address, and echoes synthetic data only for Main's exact LAN source address. It uses no elevation and makes no firewall changes. You can close the window when Main finishes, or it will stop after approximately three minutes.

Main checks both connections first. If either baseline fails, the firewall is not touched. If Windows asks to allow incoming traffic on Little Bro, do not approve it as part of this test. If the peer's existing policy refuses the baseline, report the output instead of disabling it.

Main applies one temporary outbound IPv4/TCP rule for this executable, the two selected IP addresses and the test port. It then verifies that its new test connection is denied or times out while the control still works. It closes the owning WFP session, verifies its own objects are absent in a new session and checks delivery again on both ports. It prints OUTBOUND_PILOT_PASS only when that complete sequence passes. This tests connection behavior, not an OS-attributed audit event. It does not configure persistence, port forwarding or country blocking.
