# WFP same-field grouping experiment — not qualified

Microsoft documents same-field conditions in [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0) and warns of classification overhead in [WFP best practices](https://learn.microsoft.com/en-us/windows/win32/fwp/best-practices). Neither establishes current Windows 10/11 ALE packet behavior for this product.

The existing manually approved isolated lab helper now offers explicit comparison modes of 1 and 32 conditions per filter, grouped only within one direction and address family. Both modes retain the exact approved plan, 4096 total address-condition limit, lease ceiling, dynamic session and known-key absence checks. The normal renderer and desktop remain unchanged; the comparison is not a country-scale admission path.

Physical isolated Windows acceptance is required. Use identical digest-approved plans and locally verified helper and observer hashes, on a disconnected authorized lab only. Use `run_lab.py` with `--grouping-probe 1` or `--grouping-probe 32` and an exclusive `--transcript-out`; its experimental return is deliberately nonqualifying. For independent known-key inspection, use the same grouping mode with `inspect_crash.py`. Do not run these commands on a production host or hosted Windows CI.

Compare positive and negative fresh TCP/UDP flows separately for all four ALE direction/family combinations, multiple disjoint members, gaps and protected/essential exceptions. Capture baseline and post-close restored connectivity, independently observed object absence, crash/expiry cleanup, helper process private bytes, BFE/kernel memory (separately collected), timing and classification cost. Also verify distinct-field AND scope separately before adopting any mixed-field filter. A readback match, successful transaction, helper-only memory sample or reduced filter count is not packet-equivalence proof. No fallback to a broader block or automatic retry.

No changed cap, release authorization or physical result is claimed here.
