# Engineering ↔ independent QA — GitHub communication

Use a single designated issue or PR **within the future Nyx Sentinel repo**.
For each handoff write a **new top-level GitHub comment**. Do not create
redundant routine issues. GitHub becomes the authoritative record once the
repository is provisioned.

Engineering comment begins exactly:

```text
NYX-HANDOFF: QA_READY
To: QA
From: Engineering
```

Then provide: charter, precise commit SHA, tested OS/build, test commands,
expected evidence, negative safety scope, and request for QA verdict.

QA comment begins exactly:

```text
NYX-HANDOFF: QA_RESULT
To: Engineering
From: QA
```

Then provide: exact candidate SHA, PASS/FAIL/HOLD, reproducible evidence,
blockers, and the next step. Review the project's canonical protocol before
issuing the first GitHub handoff, and adopt any more specific required marker.

**M0 local state:** Cannot post a GitHub handoff yet. On 2026-11-29 the
`dietrichailabs-oss/Nyx-Sentinel` repository was not found through the
connected GitHub account. Do not post fake progress or use an unrelated repo.
Once an owner creates the repository, seed this source tree, open exactly one
coordination issue, then keep engineering records there. Per Chairman directive, publish the Engineering `QA_READY` marker and candidate SHA only when the complete candidate is ready for consolidated independent QA. Do not hand off this interim build.
