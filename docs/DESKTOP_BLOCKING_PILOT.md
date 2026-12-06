# Main desktop blocking pilot

Use the private desktop pilot package on Main. Keep Little Bro's prior outbound peer listener unchanged and start it with Start-Little-Bro.cmd. In the desktop app open Blocking pilot, confirm both LAN addresses, and select Run outbound pilot. Confirm the scope dialog and Windows elevation prompt. The desktop remains non-elevated. A separately built, checksum-pinned helper runs the scoped test and exits. Ordinary desktop builds do not enable this button.

PASS requires both baseline connections, only the selected test connection denied or timed out during the rule, removal of both WFP objects confirmed, and both connections restored. An inconclusive result is not a firewall verdict. This does not add live country blocking, a persistent rule, or a service. Country feed refresh is disabled in this private pilot build.
