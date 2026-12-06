#!/usr/bin/env python3
"""Embed a prebuilt native budget provider in an ARM64 .so (experimental)."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from android.guard_injector import inject_guard
from android.catprotect_android import publish_pair


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--provider', type=Path, required=True)
    parser.add_argument('--platform', choices=['android', 'linux'], required=True)
    parser.add_argument('--auto-pthread', action='store_true', help='register threads created by this DSO pthread_create import')
    parser.add_argument('--auto-tls', action='store_true', help='register around this DSO pthread_key_create destructors')
    parser.add_argument('--auto-cpp-tls',action='store_true',help='adapt imported C++ thread_atexit registration')
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error('input must not be overwritten')
    data, report = inject_guard(args.input.read_bytes(), args.provider.read_bytes(), platform=args.platform, auto_pthread=args.auto_pthread, auto_tls=args.auto_tls,auto_cpp_tls=args.auto_cpp_tls)
    publish_pair(args.output, data, report)
    print(json.dumps(report))


if __name__ == '__main__':
    main()
