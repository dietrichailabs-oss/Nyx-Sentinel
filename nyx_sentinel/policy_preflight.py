"""Bridge desktop selections to an exact local policy draft. No activation."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re

from .country import CountryStore
from .enforcement import BlockPlan, MAX_WINDOWS_FILTERS, build_plan, wfp_filter_count
from .policy import validate_list
from .ranges import ListError, MAX_BYTES, parse_list

MAX_ENDPOINTS = 256
MAX_ENDPOINT_TEXT = MAX_ENDPOINTS * 81


@dataclass(frozen=True)
class LocalList:
    name: str
    digest: str
    records: tuple
    block_count: int
    allow_count: int


def load_local_list(path: Path) -> LocalList:
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    records = parse_list(raw, 'auto')
    report = validate_list(records)
    return LocalList(path.name, sha256(raw).hexdigest(), records, report.blocked, report.allowed)


@dataclass(frozen=True)
class PolicyDraft:
    plan: BlockPlan
    country_sources: tuple[tuple[str, str], ...]
    local_list: LocalList | None

    @property
    def windows_filter_count(self) -> int:
        return wfp_filter_count(self.plan)

    @property
    def windows_capacity(self) -> str:
        count = self.windows_filter_count
        result = 'exceeds the current cap' if count > MAX_WINDOWS_FILTERS else 'within the current count limit'
        return f'Windows WFP estimate: {count:,} / {MAX_WINDOWS_FILTERS:,} filters ({result}).'

    def summary(self) -> str:
        if self.local_list is None:
            local = 'None'
        else:
            local = (f'{ascii(self.local_list.name)} · SHA-256 {self.local_list.digest}'
                     f'\n  {self.local_list.block_count:,} block inputs, '
                     f'{self.local_list.allow_count:,} list-supplied allows ignored')
        countries = '\n'.join(f'  {code} · SHA-256 {digest}' for code, digest in self.country_sources)
        return (f'DRAFT ONLY · No firewall changes\n'
                f'{len(self.plan.ipv4):,} IPv4 + {len(self.plan.ipv6):,} IPv6 effective prefixes'
                f' · {len(self.plan.essential):,} essential networks excluded\n'
                f'Direction: {", ".join(self.plan.directions)} · Lease: {self.plan.lease_seconds}s\n'
                f'{self.windows_capacity}\n'
                f'Plan SHA-256: {self.plan.digest}\n'
                f'Explicit exclusions: {", ".join(self.plan.essential)}\n'
                f'Local list: {local}\n'
                f'Country cache sources (not independently qualified):\n{countries or "  None"}')

    def save_new(self, path: Path) -> None:
        # Output is byte-addressed as well as compatible with backend plan
        # validation. Never replace an existing plan or write to a protected service.
        path = Path(path)
        if path.suffix.casefold() != '.json' or ':' in path.name or path.name.casefold() == 'approved-plan.json':
            raise ListError('Save under a new draft .json filename, not approved-plan.json.')
        with path.open('xb') as stream:
            stream.write(self.plan.canonical_bytes())


def make_policy_draft(store: CountryStore, *, staged_codes: tuple[str, ...],
                      local_list: LocalList | None, essential_text: str,
                      directions: tuple[str, ...], lease_seconds: int) -> PolicyDraft:
    if type(essential_text) is not str or len(essential_text) > MAX_ENDPOINT_TEXT:
        raise ListError('Essential network inventory is too large.')
    essentials = tuple(line.strip() for line in essential_text.splitlines() if line.strip())
    if not 1 <= len(essentials) <= MAX_ENDPOINTS or any(
        len(net) > 80 or not re.fullmatch(r'[0-9a-fA-F.:]+/[0-9]{1,3}', net) for net in essentials
    ):
        raise ListError('Enter essential IPv4/IPv6 CIDRs, one per line. Use /32 or /128 for individual hosts.')
    if not staged_codes and local_list is None:
        raise ListError('Stage at least one country or include an imported local IP list.')
    records = local_list.records if local_list is not None else ()
    if staged_codes:
        draft = store.compile_staged(essential=essentials, directions=directions,
                                     lease_seconds=lease_seconds, local_records=records,
                                     expected_codes=staged_codes)
        return PolicyDraft(draft.plan, draft.sources, local_list)
    plan = build_plan(records, essential=essentials, directions=directions, lease_seconds=lease_seconds)
    return PolicyDraft(plan, (), local_list)
