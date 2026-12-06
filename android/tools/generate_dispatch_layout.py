#!/usr/bin/env python3
"""Shared dispatch-bank/role specification for C++ and operand-level assembly."""
import argparse
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
SPEC=ROOT/'android/backend/codegen/layout_spec.json'


def read_spec():
    data=json.loads(SPEC.read_text())
    expected=dict(schema=1,banks=4,role_shift=1,role_mask=3,stride_mask=127,stride_shift=1,stride_or=1,bank_shift=10)
    if any(data.get(key)!=value for key,value in expected.items()):raise ValueError('unsupported dispatch specification')
    roles=data['roles']
    if len(roles)!=4 or any(sorted(role)!=list(range(10,18)) for role in roles) or len({tuple(role) for role in roles})!=4:raise ValueError('invalid/duplicate/reserved role layout')
    if roles[0]!=list(range(10,18)):raise ValueError('identity role layout is required at index zero')
    return data


def generated():
    s=read_spec();header='// Generated from layout_spec.json; do not edit.\n#pragma once\n#include <array>\nnamespace catprotect::a64 {\n'
    asm='// Generated dispatch-bank geometry.\n'
    for key,name in [('banks','Banks'),('role_shift','RoleShift'),('role_mask','RoleMask'),('stride_mask','StrideMask'),('stride_shift','StrideShift'),('stride_or','StrideOr'),('bank_shift','BankShift')]:
        header+=f'inline constexpr unsigned kLayout{name}={s[key]};\n';asm+=f'.equ CP_LAYOUT_{key.upper()}, {s[key]}\n'
    header+='inline constexpr std::array<std::array<unsigned,8>,4> kRoleMaps{{'+','.join('{{'+','.join(map(str,r))+'}}' for r in s['roles'])+'}};\n'
    header+='inline constexpr const char* kLayoutSpecSha256="'+hashlib.sha256(SPEC.read_bytes()).hexdigest()+'";\n}\n'
    return {ROOT/'android/backend/codegen/layout_constants.hpp':header,ROOT/'android/vendor/myvmp/runtime/aarch64_dispatch_constants.inc':asm}


def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
    for path,content in generated().items():
        if a.check:
            if not path.exists() or path.read_text()!=content:raise ValueError('stale dispatch specification output: '+str(path))
        else:path.write_text(content,newline='\n')
    print('DISPATCH_LAYOUT_SPEC_'+('VERIFIED' if a.check else 'GENERATED'))


if __name__=='__main__':main()
