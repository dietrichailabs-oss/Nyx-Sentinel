# First Windows enforcement pilot

This is an isolated lab pass/fail procedure, not a production feature or permission to run on Main. Retain the already verified monitor preview separately. Use the existing digest-bound WFP trial, default one condition per filter. Do not select experimental grouping, full-country feeds or persistent rules for this pilot.

Use a directly recoverable Windows test host and an independent physical peer on a dedicated, disconnected segment. Confirm the segment has no route or bridge to household, development or remote-access networks. Assign only approved temporary lab endpoints on that segment. Keep unrelated firewall rules unchanged. Use the existing reviewed plan/matrix tools and use only peer-owned addresses on the isolated segment.

For every matrix case, run a new listener on the destination and a sender on the source with matching fresh nonce and destination port. The packet probe runs without elevation, changes no settings, and binds explicitly to the requested local endpoint. Start the receiver first, wait for its READY receipt, then run the sender. Reverse the roles for the other direction. Use distinct ports/nonces between phases. Record receipts and timestamps at both endpoints. UDP reports exact nonce and source with no response payload. TCP verifies end-to-end establishment and delivery, not individual handshake direction.

    python native/windows/wfp_packet_probe.py receive udp --local LOCAL --peer SOURCE --port PORT --nonce NONCE --isolated-lab
    python native/windows/wfp_packet_probe.py send udp --local SOURCE --peer LOCAL --port PORT --nonce NONCE --isolated-lab

Stop on a bad baseline. During the committed lease, require the expected listed versus control/essential behavior. Sender SENT is not delivery proof. Receiver NO_DELIVERY alone is not blocking proof. Correlate timed cases with the trial's owned-rule inventory and, where available, a Windows WFP drop record for the exact flow and filter. Treat ambiguity, unexpected data and errors as inconclusive. Before calling the pilot successful, independently verify trial keys absent and repeat delivery for both listed and control cases after close. Crash cleanup and large-country capacity require separate tests. Never substitute loopback fixture-test success for an enforcement result.
