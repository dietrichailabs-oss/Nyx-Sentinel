# Historical source recovery — NS-ENG-001

Research date: 2026-11-29. No original executable or historical kernel driver
was run, copied into the Sentinel tree, or included in the package.

## PeerBlock (Windows successor)

- Historical mirror: https://github.com/PeerBlock/peerblock (default `master`).
- Published source packages: https://sourceforge.net/projects/peerblock/files/
- The mirror's `license.txt` identifies **Cory Nelson (2004–2007)** for the
  PeerGuardian base code; **PeerBlock LLC (2009–2015)** for modifications;
  and **Tim Leonard** for the original work in its notice. A textual copy of the
  unchanged notice is archived at
  `docs/historical-license-reference/PeerBlock-zlib-original-license.txt`.
- Primary license: **zlib**, *not* GPL by default for this mirror. Retain the
  untouched original file-level notices if any original source is ever reused.
- Its README credits PeerGuardian 2/Phoenix Labs and the PeerBlock contributors.
- The old tree has `src/pbfilter/filter_wfp.c`,
  `src/peerblock/pbfilter_wfp.cpp`, and a `pbfilter.sys` Windows driver loading
  pathway. This is NOT suitable to ship in Sentinel v1, which forbids custom
  kernel drivers. Implement modern supported OS firewall controls instead.
- Historical build tree references Visual Studio 2010 and 2013, and the
  bundled `thirdparty/readme.txt` lists Boost 1.57, libcurl 7.22.0,
  SQLite 3.8.10.2, TinyXML 2.6.2, zlib 1.2.8, LZMA SDK 9.20, and others.
  No such obsolete bundled library was brought into this project.
- This was static code inspection only, NOT vulnerability exploit verification.

## PeerGuardian (Phoenix Labs, Linux and legacy formats)

- Project: https://sourceforge.net/projects/peerguardian/
- Linux source browser:
  https://sourceforge.net/p/peerguardian/code/ci/master/tree/
- The project publishes **GPLv3 and zlib/libpng-licensed work**. The Linux
  source is not assumed to be MIT-compatible for combination without further
  provenance review. No Linux code has been copied into Sentinel.
- Its Linux README describes an **iptables + NFQUEUE + packet MARK/REPEAT**
  arrangement that could conflict with other rules using marks and cause
  packet loops. Sentinel's Linux backend will instead use a separate
  service-owned nftables table with atomic updates and no packet-mark loops.
- Legacy-format specifications (referenced, not copied as code):
  - P2P: https://sourceforge.net/p/peerguardian/wiki/dev-blocklist-format-p2p/
  - P2B: https://sourceforge.net/p/peerguardian/wiki/dev-blocklist-format-p2b/
  - DAT: https://sourceforge.net/p/peerguardian/wiki/dev-blocklist-format-dat/
- P2B v1 uses ISO-8859-1 labels; v2 uses UTF-8; v3 uses UTF-8 label tables
  and big-endian 32-bit indices/ranges. P2B v4 was never finalized in the
  historical spec and is NOT accepted.
- P2P and DAT are legacy IPv4 formats; modern CIDR handles IPv4/IPv6.
- Historical DAT filter-level semantics are recorded: <128 = block;
  >=128 = allow. M0 preserves that distinction in parsed records, with no
  enforcement. Legacy original applications differed in handling allow rows.

## Provenance decision

**Independent reimplementation** of documented behaviors and file formats,
not a fork. Current code may carry MIT only because no historical source was
copied. Future source import is explicitly conditional on separate review of
file-specific licenses, attribution, modified-source identification, and
redistribution compliance. This audit is not a legal opinion.
