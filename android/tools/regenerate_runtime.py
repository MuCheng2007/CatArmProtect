#!/usr/bin/env python3
"""Compile checked field specs and explicit operand-role runtime templates."""
import argparse
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from generate_field_codec import generated
from generate_dispatch_layout import generated as generated_layout
from runtime_roles import ROLE_LAYOUTS,emit
ROOT=Path(__file__).resolve().parents[2]
VENDOR=ROOT/'android/vendor/myvmp'


def extract(data):
    header=struct.unpack_from('<16sHHIQQQIHHHHHH',data)
    sections=[struct.unpack_from('<IIQQQQIIQQ',data,header[6]+n*header[11]) for n in range(header[12])]
    names=sections[header[13]];names=data[names[4]:names[4]+names[5]]
    text=next(n for n,s in enumerate(sections) if names[s[0]:].split(b'\0',1)[0]==b'.text');symbols={}
    for s in sections:
        if s[1] in (4,9) and s[5]:raise RuntimeError('runtime template contains relocations')
        if s[1]!=2:continue
        strings=sections[s[6]];strings=data[strings[4]:strings[4]+strings[5]]
        for at in range(s[4],s[4]+s[5],24):
            name,_,_,index,value,_=struct.unpack_from('<IBBHQQ',data,at)
            if index==text:symbols[strings[name:].split(b'\0',1)[0].decode()]=value
    return symbols


def main():
    p=argparse.ArgumentParser();p.add_argument('--llvm',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args()
    for path,content in {**generated(),**generated_layout()}.items():
        if not path.exists() or path.read_text()!=content:raise RuntimeError('stale field codec: '+str(path))
    suffix='.exe' if (a.llvm/'clang.exe').exists() else '';clang=a.llvm/('clang'+suffix);objcopy=a.llvm/('llvm-objcopy'+suffix)
    source=VENDOR/'runtime/aarch64_vm.S';original=source.read_text()
    catalog=re.findall(r'cmp w(?:10|14|15|16), #(0x[0-9a-f]+)\s*\n\s*b.eq (myvmp_\w+)',original[original.index('.if 0'):original.index('.endif',original.index('.if 0'))])
    if len(catalog)!=110:raise RuntimeError('canonical handler catalog mismatch')
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        for role,mapping in enumerate(ROLE_LAYOUTS):
            for threaded in range(2):
                prefix='aarch64' if role==0 and threaded==0 else f'aarch64_r{role}_t{threaded}'
                expanded=subprocess.run([str(clang),'--target=aarch64-linux-gnu','-E','-P','-x','assembler-with-cpp',f'-DCP_DISPATCH_THREADED={threaded}',str(source)],check=True,capture_output=True,text=True).stdout
                assembly,changed=emit(expanded,mapping);path=tmp/'runtime.s';path.write_text(assembly)
                obj=tmp/'runtime.o';binary=tmp/'runtime.bin'
                subprocess.run([str(clang),'--target=aarch64-linux-gnu','-c',str(path),'-o',str(obj)],check=True)
                symbols=extract(obj.read_bytes());subprocess.run([str(objcopy),'-O','binary','--only-section=.text',str(obj),str(binary)],check=True)
                data=binary.read_bytes();content='// Generated operand-role runtime template.\n'+'\n'.join('    '+' '.join(f'0x{x:02x},' for x in data[n:n+12]) for n in range(0,len(data),12))+'\n'
                layout='// Generated together with the corresponding runtime blob.\n'
                for name in ('myvmp_stack_guard_meta','myvmp_vector_byte_indices','myvmp_dispatch_gates_begin','myvmp_dispatch_gates_end','myvmp_dispatch_table','myvmp_bytecode','myvmp_bad_opcode','myvmp_dispatch','myvmp_exception_resume'):
                    layout+=f'constexpr std::size_t kLayout_{name} = {symbols[name]};\n'
                layout+='struct TemplateHandler {std::uint8_t logical;std::size_t offset;const char* name;};\nconstexpr TemplateHandler kTemplateHandlers[]{\n'
                layout+=''.join(f'    {{{opcode},{symbols[name]},"{name}"}},\n' for opcode,name in catalog)+'};\n'
                for ending,value in (('_blob.inc',content),('_layout.inc',layout)):
                    target=VENDOR/'include/myvmp/runtime'/(prefix+ending)
                    if a.check:
                        if not target.exists() or target.read_text()!=value:raise RuntimeError('stale runtime variant: '+str(target))
                    else:target.write_text(value,newline='\n')
                print(f'Android AArch64 runtime: role={role} threaded={threaded} bytes={len(data)} operand_changes={changed} no relocations, blob matches={a.check}')


if __name__=='__main__':main()
