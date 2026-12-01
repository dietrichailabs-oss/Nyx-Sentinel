# Windows Server 2022 hosted read-only evidence (not physical acceptance)

GitHub documents nested virtualization as experimental and not officially supported:
https://docs.github.com/en/actions/concepts/runners/github-hosted-runners
A hosted VM is not an isolated inner Windows firewall. Network compartments are not assumed
to provide a separate BFE or to scope all four ALE layers. Do not create a compartment,
enable Hyper-V, modify runner networking, add WFP filters, or invoke the lab trial on the runner.
The separate read-only executable has a PE import allowlist and uses a read-only transaction
for layer lookup and bounded filter enumeration. It shares the trial's in-memory construction
code but excludes the mutation entry point. Counts and fixed synthetic inputs only; no
existing filter names, keys, addresses or policy content are exported.
Microsoft's FWPM_FILTER0 documentation explicitly describes consecutive same-field OR for
Windows 7 / Server 2008 R2, with AND as the general condition rule:
https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0
Local construction and available field metadata do not establish native grouping semantics,
commit, rollback, packet equivalence, or Windows 10/11 acceptance.
Physical Little Bro remains required, with separate owner approval and isolated fixture.
