# Desktop outbound range pilot

This private Windows engineering preview tests one RFC 1918 IPv4 /30. It uses a temporary Windows Filtering Platform rule scoped to the elevated test helper, the specified local address, the peer’s containing /30, and outbound TCP 47836. It does not block other apps, inbound traffic, or a country. The two TCP probes use the specified Little Bro host. A pass does not attest to every address in the range.

1. Start the previous `Start-Little-Bro.cmd` launcher on Little Bro. Wait for `PEER_READY`.
2. Extract the entire new desktop bundle on Main. Open `NyxSentinelPreview.exe` normally.
3. Open **Blocking pilot** and choose **Turn on range test**. Check the range in the confirmation and accept the Windows prompt for the helper.
4. Wait for **ACTIVE**. Choose **Turn off** to exercise early cleanup, or let the 20-second lease expire.

**ACTIVE** means the test connection was blocked while TCP 47837 still delivered. **OFF · PASS** also verifies that the helper’s filter and sublayer were removed and both probes reach the peer again. If the baseline fails, the helper does not add a rule. If cleanup cannot be verified, the app reports an unconfirmed state, not OFF.

The previous host-only pilot does not need to be repeated. The peer launcher is unchanged. Ordinary monitoring, Windows Firewall configuration, and staged country selections do not change. The range rule lives only in a dynamic WFP session. No installation or persistent service is included.
