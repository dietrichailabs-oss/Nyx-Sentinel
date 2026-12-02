"""Administrator-only, inactive review service launcher. No firewall backend."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

# This script is executed with system Python -I -B -S. The package tree must be
# root-owned and non-writable by clients. Check it before adding to sys.path.
MODULES = ('__init__', 'enforcement', 'lab_control', 'policy', 'ranges',
           'review_broker', 'review_service', 'service_admission', 'review_wire')


def trusted_payload(root):
    for path in (root, *root.parents, root / 'nyx_sentinel'):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('untrusted package ancestry')
    for path in (root / 'entry.py', *(root / 'nyx_sentinel' / (m + '.py') for m in MODULES)):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError('untrusted package file')
    # No extra importable package entries or caches in the service tree.
    if {p.name for p in (root / 'nyx_sentinel').iterdir()} != {m + '.py' for m in MODULES}:
        raise ValueError('unexpected service payload')
    if {p.name for p in root.iterdir()} != {'entry.py', 'nyx_sentinel'}:
        raise ValueError('unexpected service root payload')


def parse_settings(raw):
    def unique(pairs):
        data = {}
        for k, v in pairs:
            if k in data:
                raise ValueError('duplicate configuration field')
            data[k] = v
        return data
    if not 0 < len(raw) <= 4096:
        raise ValueError('invalid configuration size')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if type(data) is not dict or set(data) != {'client_uid', 'client_gid', 'digest', 'lifetime'}:
        raise ValueError('invalid configuration fields')
    for key in ('client_uid', 'client_gid'):
        if type(data[key]) is not int or not 0 < data[key] < 2**32 - 1:
            raise ValueError('explicit non-root client UID and GID required')
    if type(data['digest']) is not str or not re.fullmatch('[a-f0-9]{64}', data['digest']):
        raise ValueError('invalid approved policy digest')
    if type(data['lifetime']) is not int or not 1 <= data['lifetime'] <= 300:
        raise ValueError('invalid service lifetime')
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=Path('/run/nyx-sentinel-review'))
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0 or not sys.flags.isolated or not sys.dont_write_bytecode or not sys.flags.no_site:
            raise ValueError('requires administrator-managed isolated Python -I -B -S')
        root = Path(__file__).absolute().parent
        trusted_payload(root)
        sys.path.insert(0, str(root))
        from nyx_sentinel.review_broker import _protected_directory
        from nyx_sentinel.review_service import _private_regular, main as serve
        directory = _protected_directory(args.directory, 0)
        fd = os.open(directory / 'service.json', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            _private_regular(fd, 0, (0o400, 0o600))
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                data = parse_settings(stream.read(4097))
        finally:
            os.close(fd)
        info = directory.lstat()
        if stat.S_IMODE(info.st_mode) != 0o750 or info.st_gid != data['client_gid']:
            raise ValueError('review directory must match approved client group and mode 0750')
        # No client controls these arguments. No stale socket deletion option.
        return serve(['--directory', str(directory), '--service-uid', '0',
                      '--client-uid', str(data['client_uid']), '--client-gid', str(data['client_gid']),
                      '--approve-digest', data['digest'], '--lifetime', str(data['lifetime'])])
    except (OSError, ValueError, RecursionError) as exc:
        print(f'REVIEW_PREVIEW_REFUSED: {exc}', file=sys.stderr, flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
