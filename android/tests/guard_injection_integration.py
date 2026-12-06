#!/usr/bin/env python3
"""Binary-only provider graft, protected constructors, calls and unloads."""
import importlib.util
import json
from pathlib import Path
import subprocess
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('calls', ROOT/'android/tests/call_integration.py')
calls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(calls)
from android.guard_injector import inject_guard


def run(*args):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=240)
    if p.returncode:
        raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out = ROOT/'build/android-milestones/A06-binary-guard'
    out.mkdir(parents=True, exist_ok=True)
    calls.fixtures(out)
    (out/'lifecycle.c').write_text('''#include <unistd.h>
extern unsigned long cp_leaf(unsigned long);
__attribute__((visibility("protected"))) unsigned long business_startup_result;
__attribute__((visibility("protected"))) unsigned long init_seen;
static unsigned long* shutdown_sink;
__attribute__((visibility("protected"))) void set_shutdown_sink(unsigned long* p){shutdown_sink=p;}
void original_init(void){init_seen=(getpid()>0);}
void original_fini(void){if(shutdown_sink)*shutdown_sink+=100;}
__attribute__((constructor)) static void startup(void){business_startup_result=init_seen?cp_leaf(9):999;}
__attribute__((destructor)) static void shutdown(void){if(shutdown_sink)*shutdown_sink=cp_leaf(3);}
''')
    original = out/'original.so'
    run('aarch64-linux-gnu-gcc', '-shared', '-O2', '-fPIC', '-Wl,-z,max-page-size=16384',
        '-Wl,-init,original_init,-fini,original_fini', out/'calls.S', out/'lifecycle.c', '-o', original)
    provider = out/'provider.so'
    run('aarch64-linux-gnu-gcc', '-shared', '-nostdlib', '-std=c11', '-O2', '-fPIC',
        '-mno-outline-atomics', '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',
        ROOT/'android/runtime/stack_guard.c', '-o', provider)
    loader = (out/'loader.c').read_text()
    loader = loader.replace('int main(', 'static int noop_reg(uint64_t b,unsigned d,uint64_t r){return 0;}\nstatic int noop_unreg(void){return 0;}\nint main(')
    loader = loader.replace('if(!register_stack||!unregister_stack)return 14;',
        'if(!register_stack)register_stack=noop_reg;if(!unregister_stack)unregister_stack=noop_unreg;\n'
        'unsigned long* start=dlsym(h,"business_startup_result");if(!start||*start!=34)return 15;\n'
        'unsigned long end=0;void(*sink)(unsigned long*)=dlsym(h,"set_shutdown_sink");if(!sink)return 16;sink(&end);')
    loader = loader.replace('dlclose(h);', 'dlclose(h);if(end!=116)return 17;')
    (out/'loader.c').write_text(loader)
    run('aarch64-linux-gnu-gcc', '-O2', out/'loader.c', '-pthread', '-ldl', '-o', out/'loader')
    execute = lambda path: run('qemu-aarch64', '-L', '/usr/aarch64-linux-gnu', out/'loader', path)
    baseline = execute(original)
    injected, graft = inject_guard(original.read_bytes(), provider.read_bytes(), platform='linux')
    (out/'injected.so').write_bytes(injected)
    assert execute(out/'injected.so') == baseline
    config = calls.config_for(injected)
    results = []
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected, report = calls.lab.protect(injected, config, calls.lab.cp.BACKEND, Path(tmp))
        path = out/f'protected-{i}.so'
        path.write_bytes(protected)
        actual = execute(path)
        assert actual == baseline, (actual, baseline)
        report['execution'] = actual
        results.append(report)
        print('layout', i, actual, flush=True)
    refusals = []
    variants = [
        ('duplicate', injected, provider.read_bytes(), 'linux'),
        ('wrong-platform', original.read_bytes(), provider.read_bytes(), 'android'),
        ('wrong-provider', original.read_bytes(), original.read_bytes(), 'linux'),
        ('unspecified-platform', original.read_bytes(), provider.read_bytes(), 'auto')]
    component = provider.read_bytes()
    elf = calls.lab.cp.Elf(component)
    abi = next(s for s in elf.metadata.symbols if s['name'] == 'catprotect_stack_guard_abi')
    bad = bytearray(component)
    struct.pack_into('<Q', bad, elf.metadata.location(abi['value'], 8), 0)
    variants.append(('bad-abi', original.read_bytes(), bad, 'linux'))
    bad = bytearray(component)
    for section in elf.sections:
        if section[1] not in (2, 11):
            continue
        strings = elf.sections[section[6]]
        names = component[strings[4]:strings[4]+strings[5]]
        for off in range(section[4], section[4]+section[5], 24):
            row = list(calls.lab.cp.SYM.unpack_from(component, off))
            if names[row[0]:].split(b'\0', 1)[0] == b'catprotect_stack_registry':
                row[5] = 64
                calls.lab.cp.SYM.pack_into(bad, off, *row)
    variants.append(('bad-registry', original.read_bytes(), bad, 'linux'))
    bad=bytearray(component)
    for index,header in enumerate(elf.phdrs):
        if header[0]==0x6474e552:
            changed=header.copy()
            changed[6]=max(s[3]+s[5] for s in elf.sections if s[1]==8)-changed[3]
            calls.lab.cp.PH.pack_into(bad,elf.header[5]+index*calls.lab.cp.PH.size,*changed)
    variants.append(('provider-relro-bss',original.read_bytes(),bad,'linux'))
    rela = elf.metadata.location(elf.metadata.tags[7], 24)
    bad = bytearray(component)
    struct.pack_into('<Q', bad, rela+8, 0xdead)
    variants.append(('unknown-relocation', original.read_bytes(), bad, 'linux'))
    bad = bytearray(component)
    struct.pack_into('<Q', bad, rela, next(p[3] for p in elf.loads if p[1] & 1))
    variants.append(('text-relocation', original.read_bytes(), bad, 'linux'))
    bad = bytearray(original.read_bytes())
    header = list(calls.lab.cp.EH.unpack_from(bad))
    header[6] = header[11] = header[12] = header[13] = 0
    calls.lab.cp.EH.pack_into(bad, 0, *header)
    variants.append(('sectionless', bad, component, 'linux'))
    for name, source, component, platform in variants:
        try:
            inject_guard(source, component, platform=platform)
        except ValueError as error:
            refusals.append(dict(name=name, reason=str(error)))
        else:
            raise AssertionError('accepted '+name)
    graft['execution'] = 'qemu-provider-and-lifecycle-pass'
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline, graft=graft,
        runs=results, refusals=refusals, real_device_verified=False), indent=2)+'\n')
    print('BINARY_GUARD_PASS: no input SDK, 3 layouts, constructors/destructors, workers, reloads', flush=True)


if __name__ == '__main__':
    main()
