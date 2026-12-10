"""Print two-console commands for the fixed isolated Windows fixture. No sockets or execution."""
import argparse
import secrets

from nyx_sentinel.windows_country_fixture import MAIN, MAIN6, TEST, TEST6, CONTROL, CONTROL6

EXE = r'.\nyx-sentinel-country-test-peer.exe'


def print_pair(*, family, protocol, direction, case, nonce):
    local, tests, control = ((MAIN, TEST, CONTROL) if family == 4 else (MAIN6, TEST6, CONTROL6))
    remote = {'test-1': tests[0], 'test-2': tests[1], 'control': control}[case]
    sender, receiver = (('DUT', local), ('PEER', remote)) if direction == 'out' else (
        ('PEER', remote), ('DUT', local))

    def line(label, role, src, dst, timeout):
        return (f'{label} {role}: {EXE} {role} {protocol} --local {src} --peer {dst} '
                f'--port 47836 --nonce {nonce} --timeout {timeout} --isolated-lab')

    return (line(receiver[0], 'receive', receiver[1], sender[1], 15),
            line(sender[0], 'send', sender[1], receiver[1], 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', type=int, choices=(4, 6), default=4)
    parser.add_argument('--protocol', choices=('tcp', 'udp'), default='tcp')
    parser.add_argument('--direction', choices=('in', 'out'), default='out')
    parser.add_argument('--case', choices=('test-1', 'test-2', 'control'), default='test-1')
    parser.add_argument('--phase', choices=('before', 'active', 'after'), required=True)
    args = parser.parse_args()
    nonce = secrets.token_hex(16)
    expected = 'NO_DELIVERY' if args.phase == 'active' and args.case != 'control' else 'DELIVERED'
    print(f'{args.phase.upper()} / IPv{args.family} {args.protocol.upper()} {args.direction} / {args.case}')
    print('Isolated VM consoles only. On DUT use the pinned executable from its protected folder.')
    for command in print_pair(family=args.family, protocol=args.protocol, direction=args.direction,
                              case=args.case, nonce=nonce):
        print(command)
    print(f'Wait for receiver READY before running the sender. Expected receiver outcome is {expected}.')
    print('Save output from both consoles. Sender errors alone do not prove blocking.')


if __name__ == '__main__':
    main()
