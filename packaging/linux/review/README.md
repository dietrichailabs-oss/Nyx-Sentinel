# Nyx Sentinel inactive review service engineering preview

Separate opt-in engineering DEB, **not an enforcement service or QA candidate**.
The desktop DEB is unchanged. No native adapter, activation verb, firewall
capability, setuid executable, automatic start, enablement, or maintainer script
is included. This static systemd unit has no Install section. Its only capability
is CAP_CHOWN (to set the socket group); no CAP_NET_ADMIN. The unit limits sockets
to AF_UNIX and uses a private network namespace. The group allows reaching the
socket; the exact UID and challenge/digest authenticate review. Restart is off.
A new manual start explicitly creates a new inactive review generation.

## Controlled target-host acceptance (not executed yet)

Use a disposable authorized Ubuntu 24.04/Lubuntu 26.04 systemd host. Verify both
DEB hashes against the engineering manifest before installation. Use a dedicated
ordinary test account and a non-root group the account belongs to. No production
firewall or traffic needs modification for this review-only package.

1. Install the existing monitor-only desktop and the separate review DEB using
   apt, then `sudo systemctl daemon-reload`. Verify the review unit is static,
   inactive and not running. Do not enable it. Inspect the installed unit and
   file ownership. Confirm the system's sandbox features are supported.
2. As the ordinary test account, use `nyx-sentinel-preview policy-preview` with
   a local test list and explicitly reviewed essential addresses to create a
   JSON plan; record the semantic SHA-256 printed on stderr (not the file hash).
   This only renders a plan. Review the content independently.
3. As the administrator, create a **new**, empty `/run/nyx-sentinel-review`
   directory owned by root and the approved test group, mode 0750. If it already
   exists, stop and inspect it; do not overwrite or delete unknown files. Place
   the reviewed JSON as `approved-plan.json`, owned by root, mode 0600. Create
   `service.json`, root-owned mode 0600, with precisely these fields (replace
   the example integers and digest with the approved account/group and digest):

   ```json
   {"client_uid": 1000, "client_gid": 1000, "digest": "REPLACE_WITH_64_LOWERCASE_HEX_DIGEST", "lifetime": 60}
   ```

   The launcher rejects UID/GID 0, symlinks, writable ancestry, wrong owner/mode,
   oversized or duplicate-field settings, and unexpected settings keys. Lifetime
   is 1–300 seconds; plan lease limits remain independent. Files are read only.
4. `sudo systemctl start nyx-sentinel-review-preview.service`. Wait for the
   exact `REVIEW_SERVICE_READY_INACTIVE` marker in the unit journal (not merely
   `systemctl start` success). Confirm the main PID's CapEff/CapBnd contains only
   CAP_CHOWN, NoNewPrivs is 1, and its network namespace is distinct from the
   host. If any check fails, stop the unit and do not proceed. Do not broaden
   privileges or disable isolation to make the test pass.
5. From the approved ordinary account, use
   `nyx-sentinel-preview review-client --review-directory /run/nyx-sentinel-review --service-uid 0 --client-gid GID --approve-digest DIGEST`
   (replace placeholders). Expect inactive status only. A second account with
   the same group but a different UID must be rejected. Then repeat with
   `--exercise-review` to perform the one-shot inactive review/cancel; verify
   the journal and socket cleanup. The GUI can use the same four settings with
   `gui`. No activation control is introduced. Test invalid digest, missing
   settings, SIGTERM, lifetime expiry, and refusal of a pre-existing endpoint.
6. Stop explicitly (`sudo systemctl stop nyx-sentinel-review-preview.service`)
   and verify no process or live socket remains. Normal exit removes only its
   owned socket; the lock/config/plan remain. A hard-killed process can leave a
   stale socket; this package never auto-unlinks it. Retain unexpected state for
   inspection. Only the administrator may remove the known test files after
   confirming identity and quiescence. Remove the empty test directory with
   `rmdir` (never recursively delete unknown state).
7. Remove the review package with apt, then `sudo systemctl daemon-reload`;
   verify the unit and service payload are absent. Stop before upgrade/removal;
   no maintainer scripts stop the service on your behalf. Do not leave a running
   old process across package changes. Review package removal does not erase the
   separately provisioned `/run` configuration or desktop user data.

The direct extracted-process test and unit syntax verification are not an
installed systemd sandbox test, target package lifecycle test, or native
firewall test. Native enforcement remains intentionally inaccessible.
