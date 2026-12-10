"""Write a reproducible policy for two offline Windows lab guests. No firewall or network calls."""
import argparse
from pathlib import Path

from .enforcement import build_plan
from .lab_control import encode_plan
from .ranges import parse_list
from .windows_country_lab import country_app_payload

# Deliberately use separated global-unicast addresses. WFP policy excludes
# documentation and private prefixes. Assign these only on a private VM switch.
MAIN = '45.100.45.10'
TEST = ('45.100.45.21', '45.100.45.25')
CONTROL = '45.100.45.23'
MAIN6 = '2606:4700:45::10'
TEST6 = ('2606:4700:45::21', '2606:4700:45::25')
CONTROL6 = '2606:4700:45::23'


def fixture():
    targets = (*TEST, *TEST6)
    explicit_essentials = (MAIN, CONTROL, MAIN6, CONTROL6)
    return build_plan(parse_list(('\n'.join((*targets, CONTROL, CONTROL6)) + '\n').encode('ascii')),
                      essential=explicit_essentials)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--native-input', action='store_true', help='write exact native parser input for read-only CI')
    args = parser.parse_args()
    plan = fixture()
    count, payload = country_app_payload(plan, plan.digest, exact=True)
    raw = payload.encode('ascii') if args.native_input else encode_plan(plan)
    with args.output.open('xb') as output:
        output.write(raw)
    print(f'PLAN_DIGEST={plan.digest} PREFIXES={plan.prefix_count} DIRECTIONAL_FILTERS={count}')


if __name__ == '__main__':
    main()
