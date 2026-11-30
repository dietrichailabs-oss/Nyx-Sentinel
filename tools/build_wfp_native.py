#!/usr/bin/env python3
"""Build-only WFP engineering evidence collector; never executes either helper."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

INPUTS = ('CMakeLists.txt', 'wfp_trial.cpp', 'wfp_inventory.cpp')
TARGETS = ('nyx-sentinel-wfp-trial', 'nyx-sentinel-wfp-inventory')


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def write_json(path, obj):
    with path.open('x', encoding='utf-8') as f:
        json.dump(obj, f, sort_keys=True, indent=2)
        f.write('\n')


def check_input(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'not a regular input: {path}')


def stage(root, output):
    root = root.resolve(strict=True)
    source = root / 'native' / 'windows'
    if not source.is_dir() or source.is_symlink() or source.parent.is_symlink():
        raise ValueError('expected ordinary native/windows source directory')
    if output.resolve().is_relative_to(root):
        raise ValueError('output must be outside source tree')
    files = {name: source / name for name in INPUTS}
    for path in files.values():
        check_input(path)
    expected = {name: digest(path) for name, path in files.items()}
    output.mkdir(exist_ok=False)
    dest = output / 'staged'
    dest.mkdir()
    for name, path in files.items():
        with path.open('rb') as src, (dest / name).open('xb') as dst:
            shutil.copyfileobj(src, dst)
        if digest(dest / name) != expected[name] or digest(path) != expected[name]:
            raise RuntimeError(f'source changed during staging: {name}')
    manifest = {'status': 'STAGED_ONLY', 'files': expected,
                'native_execution': 'NOT RUN', 'release': 'BLOCKED'}
    write_json(output / 'source-manifest.json', manifest)
    return expected


def check_pe(path):
    check_input(path)
    with path.open('rb') as f:
        head = f.read(64)
        if len(head) != 64 or head[:2] != b'MZ':
            raise ValueError('missing DOS header')
        offset = struct.unpack_from('<I', head, 60)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError('unexpected PE offset')
        f.seek(offset)
        pe = f.read(26)
    if (len(pe) != 26 or pe[:4] != b'PE\0\0' or
            struct.unpack_from('<H', pe, 4)[0] != 0x8664 or
            struct.unpack_from('<H', pe, 24)[0] != 0x20b or
            not struct.unpack_from('<H', pe, 22)[0] & 0x0002 or
            struct.unpack_from('<H', pe, 22)[0] & 0x2000):
        raise ValueError('expected executable x64 PE32+, not DLL')


def run_logged(command, log, cwd, timeout):
    # No shell, no elevation, no native helper invocation.
    with log.open('xb') as f:
        result = subprocess.run([str(x) for x in command], cwd=cwd,
                                stdout=f, stderr=subprocess.STDOUT,
                                timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}): {log.name}')


def build(root, output, cmake):
    if (sys.platform != 'win32' or platform.machine().lower() not in ('amd64', 'x86_64')
            or struct.calcsize('P') != 8):
        raise RuntimeError('native x64 Windows Python required; use --stage-only elsewhere')
    cmake = cmake.resolve(strict=True)
    check_input(cmake)
    if cmake.name.lower() != 'cmake.exe':
        raise ValueError('explicit trusted cmake.exe required')
    cmake_sha = digest(cmake)
    expected = stage(root, output)
    commands = [
        ('cmake-version.log', [cmake, '--version'], 30),
        ('configure.log', [cmake, '-S', output / 'staged', '-B', output / 'build',
                           '-G', 'Visual Studio 17 2022', '-A', 'x64'], 300),
        ('compile.log', [cmake, '--build', output / 'build', '--config', 'Release',
                         '--target', *TARGETS], 1200),
    ]
    write_json(output / 'build-commands.json', {name: [str(x) for x in cmd]
                                               for name, cmd, _ in commands})
    try:
        for name, cmd, timeout in commands:
            if digest(cmake) != cmake_sha:
                raise RuntimeError('CMake changed during build')
            run_logged(cmd, output / name, output, timeout)
        if {name: digest(output / 'staged' / name) for name in INPUTS} != expected:
            raise RuntimeError('staged inputs changed during build')
        if digest(cmake) != cmake_sha:
            raise RuntimeError('CMake changed during build')
        binaries = {}
        for target in TARGETS:
            path = output / 'build' / 'Release' / (target + '.exe')
            check_pe(path)
            binaries[target] = {'path': path.relative_to(output).as_posix(),
                                'sha256': digest(path), 'bytes': path.stat().st_size}
        cache = output / 'build' / 'CMakeCache.txt'
        check_input(cache)
        write_json(output / 'build-result.json', {
            'status': 'NATIVE_COMPILE_PASS_ONLY', 'platform': platform.platform(),
            'python': sys.version, 'cmake_sha256': cmake_sha,
            'source_manifest_sha256': digest(output / 'source-manifest.json'),
            'commands_sha256': digest(output / 'build-commands.json'),
            'cmake_cache_sha256': digest(cache),
            'logs': {name: digest(output / name) for name, _, _ in commands},
            'binaries': binaries, 'native_execution': 'NOT RUN',
            'firewall_enforcement': 'NOT RUN', 'release': 'BLOCKED'})
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        write_json(output / 'build-failure.json', {'status': 'FAILED_OR_INCOMPLETE',
                   'error': str(error), 'native_execution': 'NOT RUN', 'release': 'BLOCKED'})
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_root', type=Path)
    parser.add_argument('output', type=Path, help='new directory outside source tree')
    parser.add_argument('--stage-only', action='store_true')
    parser.add_argument('--cmake', type=Path, help='trusted native cmake.exe')
    args = parser.parse_args()
    output = args.output.resolve()
    if args.stage_only:
        if args.cmake is not None:
            parser.error('--cmake not used in stage-only mode')
        stage(args.source_root, output)
    else:
        if args.cmake is None:
            parser.error('--cmake is required for native compilation')
        build(args.source_root, output, args.cmake)
    print(output)


if __name__ == '__main__':
    main()
