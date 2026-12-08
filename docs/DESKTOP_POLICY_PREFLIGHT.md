# Desktop policy draft

Open **Policy draft** after staging validated country data or importing a local IP list. Select the sources to include and inbound, outbound or both. Enter the essential local networks, gateway, DNS, VPN and management endpoints as CIDRs. The app builds the exact reviewed policy from the local snapshot without starting a service or changing the firewall.

- The preview reports effective IPv4 and IPv6 prefixes, exclusions, source hashes and the exact plan SHA-256. A feed's own allow entries do not override the combined policy.
- Windows capacity is a count against the existing one-prefix-per-direction renderer. Over-cap drafts are not truncated and cannot pass the current Windows renderer. Being within the count limit is not native activation or packet proof.
- **Save draft JSON** writes a new file only. Its file hash equals the plan digest, and the same JSON is accepted by the existing backend plan decoder. It remains a draft, not an administrator-approved plan. The country cache is not independent geographic or registry qualification. No source authorization or production limits have changed.

Public CI exercises the GUI with synthetic local inputs and builds a helper-free Windows desktop. It does not publish an executable or make firewall changes.
