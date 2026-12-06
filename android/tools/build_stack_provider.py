#!/usr/bin/env python3
"""Build the native provider used by experimental binary-only injection."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from android.catprotect_android import Elf, publish_pair, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--platform', choices=['android', 'linux'], required=True)
    parser.add_argument('--compiler', type=Path, help='native host compiler executable; Linux requires an AArch64 compiler')
    parser.add_argument('--ndk', type=Path, default=ROOT/'build/android-lab/toolchains/android-ndk-r30')
    args = parser.parse_args()
    compiler = args.compiler or args.ndk/'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe'
    if args.platform == 'linux' and args.compiler is None:
        parser.error('--platform linux requires --compiler')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    source = ROOT/'android/runtime/stack_guard.c'
    header = source.with_suffix('.h')
    flags = ['-shared', '-nostdlib', '-std=c11', '-O2', '-fPIC', '-mno-outline-atomics',
        '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
        '-Wall', '-Wextra', '-Werror', '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic']
    if args.platform == 'android':
        flags += ['--target=aarch64-linux-android23', '-Wl,--pack-dyn-relocs=none']
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        target = Path(tmp)/'provider.so'
        result = subprocess.run([str(compiler), *flags, str(source), '-o', str(target)],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        if result.returncode:
            raise RuntimeError(result.stdout+result.stderr)
        data = target.read_bytes()
        elf = Elf(data)
        if elf.metadata.blockers or elf.metadata.needed or elf.metadata.versions['requirements']:
            raise ValueError('provider must have unversioned imports without dependencies or metadata blockers')
        report = dict(schema=1, platform=args.platform, compiler=str(compiler), flags=flags,
            source_sha256=sha(source.read_bytes()), header_sha256=sha(header.read_bytes()),
            tls_slots_sha256=sha(source.with_name('tls_slots.inc').read_bytes()),
            dynamic_jni_sha256=sha(source.with_name('dynamic_jni.inc').read_bytes()),
            provider_sha256=sha(data), execution='not_verified')
        publish_pair(args.output, data, report)
    print(json.dumps(dict(output=str(args.output), **report)))


if __name__ == '__main__':
    main()
