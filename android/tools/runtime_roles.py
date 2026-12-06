"""Operand-level role emission inside explicit interpreter/ABI regions."""
import re
from generate_dispatch_layout import read_spec

ROLE_LAYOUTS=read_spec()['roles']
LABEL=re.compile(r'^\s*([.$\w]+):\s*(.*)$')
INSTRUCTION=re.compile(r'^(\s*)([a-z][a-z0-9.]*)(\s+)(.*)$')
REGISTER=re.compile(r'(?<![\w.])([wx])(1[0-7])(?![\w.])')


def validate(layout):
    if len(layout)!=8 or sorted(layout)!=list(range(10,18)):raise ValueError('roles must bijectively use x10..x17')


def emit(source,layout):
    validate(layout);active=False;capture=False;counts={name:0 for name in ('myvmp_roles_begin','myvmp_abi_capture_begin','myvmp_abi_capture_end')};output=[];changed=0
    for line in source.splitlines():
        code,separator,comment=line.partition('//');label=LABEL.match(code);prefix=''
        if label:
            name,code=label.groups();prefix=name+': '
            if name in counts:
                counts[name]+=1
                if name=='myvmp_roles_begin':active=True
                elif name=='myvmp_abi_capture_begin':capture=True
                else:capture=False
        match=INSTRUCTION.match(code)
        if match and active and not capture:
            indent,mnemonic,space,operands=match.groups()
            # Registers are parsed only from operand tokens, never labels, data,
            # immediates, SIMD names, entry snapshots or native return captures.
            def register(token):
                nonlocal changed
                width,index=token.groups();actual=layout[int(index)-10]
                changed+=actual!=int(index);return width+str(actual)
            operands=REGISTER.sub(register,operands);code=indent+mnemonic+space+operands
        if active and code.strip().startswith(('.inst ','.word ')):raise ValueError('opaque instruction in role region')
        output.append(prefix+code+(separator+comment if separator else ''))
    if any(value!=1 for value in counts.values()) or capture:raise ValueError('invalid explicit role/ABI regions')
    return '\n'.join(output)+'\n',changed
