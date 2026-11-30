# Windows WFP build-only evidence tool — engineering add-on

This standalone add-on was checked against the locally accessible M0.17
Directional Lab Supplement, SHA-256
`5a49bdbadb88196a8478c48ce5c57fabc5eaa4d4738193b619e801c3c3b18d71`.
The newer Network Events checkpoint was reported by the scheduled run but
was not mounted in this conversation. This archive is NOT a replacement
for it. Add `tools/build_wfp_native.py` to the latest verified source only
after confirming no existing file would be overwritten.

## Native build (not run)

On an authorized physical Windows x64 engineering host, use trusted,
preinstalled x64 Python 3.11+, CMake and Visual Studio 2022 C++ build tools
with the Windows SDK. Work as an ordinary user in an access-controlled
engineering directory. Use a fresh output directory outside the source.

```powershell
python -I tools/build_wfp_native.py C:\Engineering\NyxSentinel C:\Engineering\WfpBuild01 --cmake 'C:\Program Files\CMake\bin\cmake.exe'
```

The tool stages the three CMake/C++ files and records exact SHA-256s,
configures and compiles both targets, retains configure and compiler logs,
and records binary hashes and x64 PE header checks. It does not execute
helpers, install anything, sign files, modify firewall policy, download
software or request elevation. It does not prove compiler/toolchain trust,
complete source provenance, runtime behavior, or rollback. The CMake
source and installed tools must be independently trusted before execution.
A build-result PASS is compile-only and not QA_READY. Preserve the entire
output directory even on failure. Native traffic and crash verification
remain separate, authorized isolated-lab steps in docs/M0.17.md.

Local verification: five build-tool checks passed (real source staging,
output collision refusal, source-tree output refusal, non-Windows refusal,
synthetic PE sanity). Windows compilation and native execution NOT RUN.
