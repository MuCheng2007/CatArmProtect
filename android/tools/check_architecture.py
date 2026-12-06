#!/usr/bin/env python3
"""Check the standalone Android component, without the Windows parent tree.

SPDX-License-Identifier: GPL-3.0-only
"""
import argparse
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[2]
ANDROID=ROOT/'android'
INCLUDES=[ANDROID/'vendor/myvmp/include',ANDROID/'backend',ANDROID/'runtime']
CHECKS=('value-objects','boundaries','header-cycles','source-set')

def sources():
    return sorted(p for directory in ('backend','runtime','vendor/myvmp/include','vendor/myvmp/src','vendor/myvmp/runtime')
                  for p in (ANDROID/directory).rglob('*') if p.suffix in ('.cpp','.hpp','.c','.h','.S','.inc'))

def without_literals(text):
    pattern=r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    return re.sub(pattern,lambda m:'\n'*m[0].count('\n'),text)

def run_check(name):
    files=sources();errors=[];headers={p.resolve():[] for p in files if p.suffix in ('.h','.hpp')}
    if not files:raise ValueError('Android production source set is empty')
    for path in files:
        text=path.read_text(encoding='utf-8-sig');relative=path.relative_to(ROOT).as_posix()
        if name=='value-objects':
            if re.search(r'\b(?:virtual|override|dynamic_cast|typeid)\b',without_literals(text)):
                errors.append(relative+': C++ virtual dispatch/RTTI keyword')
        if name in ('boundaries','header-cycles'):
            for include in re.findall(r'^\s*#\s*include\s*"([^"]+)"',text,re.M):
                target=next((p.resolve() for base in [path.parent,*INCLUDES] if (p:=base/include).is_file()),None)
                if target is None:errors.append(relative+': unresolved include '+include);continue
                if not target.is_relative_to(ANDROID.resolve()):errors.append(relative+': include outside Android component')
                if path.resolve() in headers and target in headers:headers[path.resolve()].append(target)
    if name=='header-cycles':
        active=set();done=set()
        def visit(path,chain):
            if path in active:errors.append('header cycle: '+' -> '.join(p.relative_to(ROOT).as_posix() for p in [*chain,path]));return
            if path in done:return
            active.add(path)
            for target in headers[path]:visit(target,[*chain,path])
            active.remove(path);done.add(path)
        for path in headers:visit(path,[])
    if name=='source-set':
        cpp=list((ANDROID/'vendor/myvmp/src').rglob('*.cpp'))
        if not cpp or not (ANDROID/'backend/main.cpp').is_file():errors.append('backend C++ source missing')
        if '-fno-rtti' not in (ANDROID/'backend/build.sh').read_text():errors.append('canonical backend build lost -fno-rtti')
        runtime=ANDROID/'vendor/myvmp/include/myvmp/runtime'
        for role in range(4):
            for threaded in range(2):
                prefix='aarch64' if (role,threaded)==(0,0) else f'aarch64_r{role}_t{threaded}'
                for suffix in ('_blob.inc','_layout.inc'):
                    if not (runtime/(prefix+suffix)).is_file():errors.append('generated runtime variant missing: '+prefix+suffix)
    if errors:raise ValueError('\n'.join(errors))
    return dict(check=name,pass_=True,production_files=len(files),headers=len(headers))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',choices=CHECKS);a=p.parse_args()
    print(json.dumps([run_check(name) for name in ([a.check] if a.check else CHECKS)],indent=2))
if __name__=='__main__':main()
