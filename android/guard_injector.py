"""Embed the native stack provider into an existing AArch64 shared object.

Experimental binary graft: preserve original VAs and symbol indices; eagerly
relocate the provider's PLT through the combined RELA table. No sidecar DSO.
SPDX-License-Identifier: GPL-3.0-only
"""
import struct

from android.catprotect_android import Elf, EH, PH, SH, SYM, PAGE, align, sha, Rejected
from android.abi_contract import AbiSignature, NativeCallPlan
from android.jni_tables import read_jni_tables
from android.native_codegen import stub


def _symbols(elf, kind):
    for section in elf.sections:
        if section[1] != kind:
            continue
        strings = elf.sections[section[6]]
        names = elf.data[strings[4]:strings[4]+strings[5]]
        for off in range(section[4], section[4]+section[5], SYM.size):
            row = list(SYM.unpack_from(elf.data, off))
            yield names[row[0]:].split(b'\0', 1)[0].decode(), row


def _hash(name):
    value = 0
    for byte in name.encode():
        value = (value << 4) + byte
        high = value & 0xf0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value


def _wrapper(va, targets):
    return stub('constructor',va,*targets)


def _gateway(va, enter, business, leave, stack_bytes):
    return stub('gateway',va,enter,business,leave,stack_bytes)


def _relro_bootstrap(va,helper,begin,size):
    return stub('relro',va,helper,begin,size)


def inject_guard(data, provider, *, platform, auto_pthread=False, thread_entries=None, jni_tables=None, auto_tls=False, auto_cpp_tls=False, register_natives_sites=None):
    """Return one self-contained DSO and an auditable graft report.

    provider must be built from stack_guard.c using -nostdlib -Bsymbolic,
    with unversioned imports and ordinary RELA. platform is explicit because
    adding Android's libc.so to a glibc DSO (or vice versa) is invalid.
    """
    if platform not in ('android', 'linux'):
        raise Rejected('guard injection requires explicit android/linux platform')
    original, donor = Elf(data), Elf(provider)
    m, dm = original.metadata, donor.metadata
    if not original.sections or not donor.sections:
        raise Rejected('guard injection requires section headers')
    if any(s['name'].startswith('catprotect_stack_') for s in m.symbols):
        raise Rejected('input already contains or imports a stack provider')
    if m.blockers or dm.blockers:
        raise Rejected('guard injection metadata blocker: '+str(m.blockers+dm.blockers))
    if not m.entries or not dm.entries or dm.needed or dm.versions['requirements'] or dm.tls:
        raise Rejected('provider must have unversioned imports, no dependencies or TLS')
    if any(tag in dm.tags for tag in (12, 13, 17, 36, 0x6fffe000, 0x60000011)):
        raise Rejected('provider requires ordinary RELA and init/fini arrays only')
    if dm.tags.get(27) != 8 or dm.tags.get(28) != 8:
        raise Rejected('provider requires exactly one constructor and destructor')
    libc = 'libc.so' if platform == 'android' else 'libc.so.6'
    if ('libc.so.6' if platform == 'android' else 'libc.so') in m.needed:
        raise Rejected('input libc differs from requested platform')
    provider_symbols = dict(_symbols(donor, 2))
    for name in ('register_loading_thread', 'destroy_registry', 'catprotect_stack_guard_abi', 'catprotect_stack_registry'):
        if name not in provider_symbols:
            raise Rejected('provider missing '+name)
    if 'catprotect_lock_relro' not in provider_symbols:
        raise Rejected('provider requires RELRO bootstrap support; rebuild the native component')
    relros=[p for p in donor.phdrs if p[0]==0x6474e552]
    if len(relros)!=1 or not relros[0][6]:raise Rejected('provider requires one nonempty RELRO region')
    relro=relros[0]
    names_section=donor.sections[donor.header[13]]
    names=donor.data[names_section[4]:names_section[4]+names_section[5]]
    for page in (4096,16384):
        low=relro[3]&-page;high=align(relro[3]+relro[6],page)
        if any(s[1]==8 and s[2]&1 and s[3]<high and low<s[3]+s[5] and
               not (names[s[0]:].split(b'\0',1)[0]==b'.relro_padding' and
                    relro[3]<=s[3] and s[3]+s[5]<=relro[3]+relro[6]) for s in donor.sections):
            raise Rejected('provider mutable BSS overlaps rounded RELRO')
    abi = provider_symbols['catprotect_stack_guard_abi']
    if abi[5] != 8 or dm.read(abi[4], 8, 'guard ABI') != struct.pack('<Q', 0x4350475347000001):
        raise Rejected('provider ABI version mismatch')
    registry = provider_symbols['catprotect_stack_registry']
    if registry[5] != 8192 or registry[4] % 64 or not any(
            p[1] & 2 and p[3] <= registry[4] and registry[4]+8192 <= p[3]+p[6] for p in donor.loads):
        raise Rejected('provider registry requires aligned writable 128-slot storage')
    for name in ('register_loading_thread', 'destroy_registry'):
        donor.offset(provider_symbols[name][4], 4)
    for tag in (12, 13):
        if m.tags.get(tag):
            original.offset(m.tags[tag], 4)
    entries = {}
    sites=[]
    if register_natives_sites is not None:
        if not isinstance(register_natives_sites,list) or not 1<=len(register_natives_sites)<=128:
            raise Rejected('RegisterNatives sites require a nonempty bounded list')
        if 'catprotect_register_natives' not in provider_symbols:raise Rejected('provider lacks runtime JNI registration support')
        seen=set()
        for site in register_natives_sites:
            if not isinstance(site,dict) or set(site)!={'va','register'}:raise Rejected('RegisterNatives site requires va and register')
            va=int(str(site['va']),0);reg=site['register']
            if va%4 or type(reg) is not int or reg not in range(4,30) or reg==18 or va in seen:
                raise Rejected('invalid/duplicate RegisterNatives BLR site')
            offset=original.offset(va,4)
            if struct.unpack_from('<I',data,offset)[0]!=(0xd63f0000|(reg<<5)):
                raise Rejected('RegisterNatives site does not match its declared BLR register')
            seen.add(va);sites.append(dict(va=va,register=reg,offset=offset))
    if thread_entries is not None:
        if not isinstance(thread_entries, dict) or not thread_entries:
            raise Rejected('thread entries require a nonempty symbol/signature object')
        for name, signature in thread_entries.items():
            if not isinstance(name, str) or name.startswith('catprotect_'):
                raise Rejected('invalid thread entry symbol')
            plan = NativeCallPlan.create(AbiSignature.parse(signature))
            va, size = original.symbol(name)
            original.offset(va, size)
            matches = [i for i, s in enumerate(m.symbols) if s['name'] == name and s['section'] and s['info'] & 15 == 2 and s['other'] & 3 in (0, 3)]
            if len(matches) != 1:
                raise Rejected('thread entry must be a unique exported function: '+name)
            entries[name] = dict(original_va=va, original_size=size, symbol_index=matches[0], stack_bytes=plan.stack_bytes,
                signature=dict(arguments=list(plan.signature.arguments),result=plan.signature.result,sret_size=plan.signature.sret_size))
    table_entries=read_jni_tables(original,jni_tables) if jni_tables is not None else {}
    entries.update(table_entries)
    if entries:
        for helper in ('catprotect_stack_enter','catprotect_stack_leave'):
            if helper not in provider_symbols or provider_symbols[helper][1] & 15 != 2:
                raise Rejected('provider does not support scoped thread entries')
            donor.offset(provider_symbols[helper][4],4)
    redirected = {}
    hook_slots={}
    hooks={}
    if auto_pthread:hooks['pthread_create']='catprotect_pthread_create'
    if auto_tls:hooks['pthread_key_create']='catprotect_pthread_key_create'
    if auto_cpp_tls:
        available={m.symbols[r['symbol']]['name'] for r in m.relocations if r['symbol'] and not m.symbols[r['symbol']]['section']}
        for name in ('__cxa_thread_atexit','__cxa_thread_atexit_impl'):
            if name in available:hooks[name]='catprotect_cxa_thread_atexit'
        if not any(name in hooks for name in ('__cxa_thread_atexit','__cxa_thread_atexit_impl')):
            raise Rejected('automatic C++ TLS registration requires a thread_atexit import')
    for imported,helper in hooks.items():
        hook_slots[imported]=[]
        wrapper = provider_symbols.get(helper)
        if not wrapper or wrapper[1] & 15 != 2 or not wrapper[3]:
            raise Rejected('provider does not support '+helper)
        donor.offset(wrapper[4], 4)
        for relocation in m.relocations:
            symbol = m.symbols[relocation['symbol']] if relocation['symbol'] else None
            if not symbol or symbol['name'] != imported:
                continue
            if symbol['section'] or symbol['info'] & 15 not in (0, 2) or relocation['type'] not in (257, 1025, 1026) or relocation['format'] not in ('RELA', 'JMPRELA'):
                raise Rejected(imported+' interception requires an imported ordinary RELA function pointer')
            # Function+offset pointers do not have the pthread_create ABI.
            table = m.read_pair(23, 2, 'JMPRELA') if relocation['format'] == 'JMPRELA' else m.read_pair(7, 8, 'RELA')
            records = [r for r in struct.iter_unpack('<QQq', table) if r[0] == relocation['target']]
            if len(records) != 1 or records[0][2] != 0 or relocation['target'] in redirected:
                raise Rejected(imported+' relocation must have zero addend and a unique target')
            redirected[relocation['target']] = wrapper[4]
            hook_slots[imported].append(relocation['target'])
        if not hook_slots[imported]:
            raise Rejected('automatic registration requires a '+imported+' import relocation')

    output = bytearray(data)
    sections = [list(s) for s in original.sections]
    names_section = sections[original.header[13]]
    section_names = bytearray(data[names_section[4]:names_section[4]+names_section[5]])
    def section_name(name):
        index = len(section_names)
        section_names.extend(name.encode()+b'\0')
        return index
    headers = [p.copy() for p in original.phdrs]
    if not any(p[0] == 6 for p in headers):
        headers.insert(0, [6, 4, 0, 0, 0, 0, 0, 8])
    delta = align(max(p[3]+p[6] for p in original.loads), PAGE)
    donor_start = align(len(output), PAGE)
    output.extend(bytes(donor_start-len(output)))
    output.extend(provider)
    for p in donor.loads:
        if p[2] % PAGE != p[3] % PAGE:
            raise Rejected('provider LOAD congruence mismatch')
        headers.append([1, p[1], donor_start+p[2], delta+p[3], delta+p[3], p[5], p[6], PAGE])
    mapping = {}
    for index, section in enumerate(donor.sections):
        if not section[2] & 2:
            continue
        mapping[index] = len(sections)
        copy = list(section)
        copy[0] = section_name('.cp.guard.'+str(index))
        copy[3] += delta
        copy[4] += donor_start
        copy[6] = 0
        # Donor loader metadata is inert after grafting. Only the combined
        # tables below may be interpreted as ELF symbol/relocation tables.
        if copy[1] != 8:
            copy[1] = 1
        copy[9] = 0
        sections.append(copy)

    # Appended code has a separate RX LOAD. Original INIT/FINI arrays stay at
    # their original addresses and keep all original relocation records.
    code_off = align(len(output), PAGE)
    code_va = align(delta+max(p[3]+p[6] for p in donor.loads), PAGE)
    init_targets = [delta+provider_symbols['register_loading_thread'][4]]
    if m.tags.get(12):
        init_targets.append(m.tags[12])
    # Keep the original loader RELRO segment intact; a separate native bootstrap
    # protects the donor range using the actual kernel page size after relocation.
    init_size=len(_wrapper(code_va,[code_va,*init_targets]))
    fini_targets = ([m.tags[13]] if m.tags.get(13) else [])+[delta+provider_symbols['destroy_registry'][4]]
    fini_size=len(_wrapper(code_va,fini_targets))
    bootstrap_va=code_va+align(init_size)+align(fini_size)
    init = _wrapper(code_va, [bootstrap_va,*init_targets])
    fini_va = code_va+align(len(init))
    code = init+bytes(fini_va-code_va-len(init))+_wrapper(fini_va, fini_targets)
    code += bytes(bootstrap_va-code_va-len(code))+_relro_bootstrap(bootstrap_va,
        delta+provider_symbols['catprotect_lock_relro'][4],delta+relro[3],relro[6])
    lifecycle_section = len(sections)
    for name, entry in entries.items():
        offset = align(len(code))
        entry['gateway_va'] = code_va+offset
        blob = _gateway(entry['gateway_va'], delta+provider_symbols['catprotect_stack_enter'][4],
            entry['original_va'], delta+provider_symbols['catprotect_stack_leave'][4], entry['stack_bytes'])
        entry['gateway_size'] = len(blob)
        code += bytes(offset-len(code))+blob
    for site in sites:
        offset=align(len(code));site['stub_va']=code_va+offset
        target=delta+provider_symbols['catprotect_register_natives'][4]
        code+=bytes(offset-len(code))+stub('jni',site['stub_va'],site['register'],target)
        output[site['offset']:site['offset']+4]=stub('call',site['va'],site['stub_va'])
    output.extend(bytes(code_off-len(output)))
    output.extend(code)
    headers.append([1, 5, code_off, code_va, code_va, len(code), len(code), PAGE])
    sections.append([section_name('.cp.guard.lifecycle'), 1, 6, code_va, code_off, len(code), 0, 0, 16, 0])

    # Keep old indices and strings so original relocations/version requirements
    # are unchanged. Provider exports receive real section indices in this ELF.
    strings = bytearray(m.strings)
    def string(name):
        index = len(strings)
        strings.extend(name.encode()+b'\0')
        return index
    symbols = [list(row) for _, row in _symbols(original, 11)]
    symbol_names = [s['name'] for s in m.symbols]
    if len(symbols) != len(symbol_names):
        raise Rejected('original dynsym count differs from dynamic hash')
    expected_symbols = [s.copy() for s in m.symbols]
    for name, entry in entries.items():
        if entry['symbol_index'] is None:
            continue
        row = symbols[entry['symbol_index']]
        row[3:6] = [lifecycle_section, entry['gateway_va'], entry['gateway_size']]
        expected_symbols[entry['symbol_index']].update(section=lifecycle_section, value=entry['gateway_va'], size=entry['gateway_size'])
        # Keep optional debug symbols consistent with the exported lookup VA.
        for section in original.sections:
            if section[1] != 2:
                continue
            ns = original.sections[section[6]]
            names = data[ns[4]:ns[4]+ns[5]]
            for off in range(section[4], section[4]+section[5], SYM.size):
                debug = list(SYM.unpack_from(data, off))
                if names[debug[0]:].split(b'\0', 1)[0].decode() == name and debug[4] == entry['original_va']:
                    debug[3:6] = row[3:6]
                    SYM.pack_into(output, off, *debug)
    symbol_map = {0: 0}
    existing = {name: i for i, name in enumerate(symbol_names) if name}
    for index, (name, row) in enumerate(_symbols(donor, 11)):
        if index == 0:
            continue
        if row[1] >> 4 == 0:
            # Keep ELF's local-before-global ordering. A donor relocation that
            # references one of these locals is rejected below, not guessed.
            continue
        # Always add a distinct unversioned provider import. Reusing a versioned
        # original import could bind a different ABI.
        if row[3] and name in existing:
            raise Rejected('provider export collides with input symbol '+name)
        row[0] = string(name)
        if row[3]:
            if row[3] not in mapping:
                raise Rejected('provider dynsym references a non-allocated section')
            row[3] = mapping[row[3]]
            row[4] += delta
        symbol_map[index] = len(symbols)
        symbols.append(row)
        symbol_names.append(name)
    rela = bytearray()
    table_slots={entry['table_slot_va']:entry for entry in table_entries.values()}
    for record in struct.iter_unpack('<QQq', m.read_pair(7, 8, 'original RELA') if 7 in m.tags else b''):
        if record[0] in table_slots:
            record=(record[0],1027,table_slots[record[0]]['gateway_va'])
        if record[0] not in redirected:
            rela.extend(struct.pack('<QQq', *record))
    # Remove redirected slots from JMPREL. Its processor-specific lazy-binding
    # path must never see RELATIVE records. The real provider pthread_create
    # import is added separately below and always resolves to libc.
    plt = None
    if redirected:
        for target, wrapper in redirected.items():
            rela.extend(struct.pack('<QQq', target, 1027, delta+wrapper))
        if 23 in m.tags:
            if m.tags.get(20) != 7:
                raise Rejected('auto pthread registration requires RELA PLT relocations')
            plt = b''.join(struct.pack('<QQq', *r) for r in struct.iter_unpack('<QQq', m.read_pair(23, 2, 'JMPRELA')) if r[0] not in redirected)
    added_relocations = 0
    for address, size in ((7, 8), (23, 2)):
        if address not in dm.tags:
            continue
        if address == 23 and dm.tags.get(20) != 7:
            raise Rejected('provider PLT requires RELA')
        for target, info, addend in struct.iter_unpack('<QQq', dm.read_pair(address, size, 'provider RELA')):
            kind, index = info & 0xffffffff, info >> 32
            if kind == 1027 and index == 0:
                addend += delta
            elif kind in (257, 1025, 1026) and index in symbol_map:
                info = (symbol_map[index] << 32) | (1025 if kind == 1026 else kind)
            else:
                raise Rejected('unsupported provider dynamic relocation '+str(kind))
            rela.extend(struct.pack('<QQq', target+delta, info, addend))
            added_relocations += 1
    buckets = max(1, len(symbols)//2)
    heads, chains = [0]*buckets, [0]*len(symbols)
    for index, name in enumerate(symbol_names[1:], 1):
        slot = _hash(name) % buckets
        chains[index], heads[slot] = heads[slot], index
    hash_bytes = struct.pack('<'+'I'*(2+buckets+len(chains)), buckets, len(chains), *heads, *chains)
    versym = None
    if 0x6ffffff0 in m.tags:
        versym = m.read(m.tags[0x6ffffff0], len(m.symbols)*2, 'VERSYM')+b'\x01\x00'*(len(symbols)-len(m.symbols))
    needed_index = string(libc) if libc not in m.needed else None
    meta_off = align(len(output), PAGE)
    meta_va = align(code_va+len(code), PAGE)
    count = len(headers)+1
    if count >= 256:
        raise Rejected('too many program headers after guard injection')
    meta = bytearray(align(count*PH.size))
    def put(blob, alignment=8):
        cursor = align(len(meta), alignment)
        meta.extend(bytes(cursor-len(meta)))
        meta.extend(blob)
        return meta_va+cursor, meta_off+cursor, len(blob)
    locations = {}
    locations[5] = put(strings)
    locations[6] = put(b''.join(SYM.pack(*s) for s in symbols))
    locations[4] = put(hash_bytes)
    locations[7] = put(rela)
    if plt is not None:
        locations[23] = put(plt)
    if versym is not None:
        locations[0x6ffffff0] = put(versym)
    replacements = {tag: pos[0] for tag, pos in locations.items()}
    replacements.update({10: len(strings), 8: len(rela), 9: 24, 12: code_va, 13: fini_va})
    if plt is not None:
        replacements[2] = len(plt)
    if 39 in m.tags:
        replacements[39] = len(symbols)*24
    dynamic_entries = [(tag, value) for tag, value in m.entries if tag not in replacements and tag not in (0, 0x6ffffef5)]
    dynamic_entries += list(replacements.items())
    if needed_index is not None:
        dynamic_entries.append((1, needed_index))
    dynamic = put(b''.join(struct.pack('<qQ', *e) for e in dynamic_entries+[(0, 0)]))
    headers.append([1, 4, meta_off, meta_va, meta_va, len(meta), len(meta), PAGE])
    for p in headers:
        if p[0] == 6:
            p[1:] = [4, meta_off, meta_va, meta_va, count*PH.size, count*PH.size, 8]
        elif p[0] == 2:
            p[1:] = [4, dynamic[1], dynamic[0], dynamic[0], dynamic[2], dynamic[2], 8]
    for index, p in enumerate(headers):
        PH.pack_into(meta, index*PH.size, *p)
    output.extend(bytes(meta_off-len(output)))
    output.extend(meta)
    # Keep loader-facing section geometry consistent with PT_DYNAMIC.
    by_type = {11: 6, 6: None, 5: 4, 0x6fffffff: 0x6ffffff0}
    dynsym_index = next(i for i, s in enumerate(sections) if s[1] == 11)
    dynstr_index = sections[dynsym_index][6]
    for index, s in enumerate(sections[:len(original.sections)]):
        tag = 5 if index == dynstr_index else by_type.get(s[1], -1)
        if s[1] == 4 and s[3] == m.tags.get(7):
            tag = 7
        elif s[1] == 4 and s[3] == m.tags.get(23) and plt is not None:
            tag = 23
        if tag is None:
            pos = dynamic
        elif tag in locations:
            pos = locations[tag]
        else:
            continue
        s[3:6] = [pos[0], pos[1], pos[2]]
    # The GNU hash section is historical; DT_GNU_HASH is intentionally removed.
    # A new SysV hash section describes the complete, index-stable symbol table.
    if not any(s[1] == 5 for s in original.sections):
        pos = locations[4]
        sections.append([section_name('.cp.guard.hash'), 5, 2, pos[0], pos[1], pos[2], dynsym_index, 0, 8, 4])
    shstr_off = len(output)
    output.extend(section_names)
    names_section[4:6] = [shstr_off, len(section_names)]
    shoff = align(len(output), 8)
    output.extend(bytes(shoff-len(output)))
    output.extend(b''.join(SH.pack(*s) for s in sections))
    h = original.header.copy()
    h[5], h[6], h[10], h[12] = meta_off, shoff, count, len(sections)
    EH.pack_into(output, 0, *h)
    final = Elf(output)
    if final.metadata.blockers:
        raise Rejected('injected metadata has blockers: '+str(final.metadata.blockers))
    if final.metadata.symbols[:len(m.symbols)] != expected_symbols:
        raise Rejected('injection changed original dynamic symbols')
    expected_relocations = [r.copy() for r in m.relocations if r['target'] not in redirected]
    for relocation in expected_relocations:
        if relocation['target'] in table_slots:
            relocation.update(type=1027,symbol=0,pointer=table_slots[relocation['target']]['gateway_va'])
            continue
        for entry in entries.values():
            if entry['symbol_index'] is not None and relocation['symbol'] == entry['symbol_index'] and relocation['pointer'] is not None:
                if relocation['pointer'] != entry['original_va'] or relocation['type'] not in (257, 1025, 1026):
                    raise Rejected('thread entry relocation must reference the complete function')
                relocation['pointer'] = entry['gateway_va']
    original_writes = {r['target'] for r in m.relocations}
    remaining = [r for r in final.metadata.relocations if r['target'] in original_writes and r['target'] not in redirected]
    if remaining != expected_relocations:
        raise Rejected('injection changed original relocations')
    for target, wrapper in redirected.items():
        records = [r for r in final.metadata.relocations if r['target'] == target]
        if len(records) != 1 or records[0]['type'] != 1027 or records[0]['pointer'] != delta+wrapper:
            raise Rejected('pthread_create redirection verification failed')
    if final.metadata.needed[:len(m.needed)] != m.needed:
        raise Rejected('injection changed original dependency order')
    return bytes(output), dict(schema=1, operation='embed-stack-provider', platform=platform,
        input_sha256=sha(data), provider_sha256=sha(provider), output_sha256=sha(output),
        added_dynamic_symbols=len(symbols)-len(m.symbols), added_relocations=added_relocations,
        provider_va_delta=delta, source_rebuild_required=False, sidecar_required=False,
        original_symbols_and_relocations_preserved=not bool(redirected or entries),
        register_natives_sites=sites,runtime_jni_binding_limit=128 if sites else 0,
        other_original_relocations_preserved=True,
        pthread_create_redirected_slots=sorted(hook_slots.get('pthread_create',[])),
        pthread_key_create_redirected_slots=sorted(hook_slots.get('pthread_key_create',[])),
        automatic_worker_registration='target-pthread-create-only' if auto_pthread else False,
        tls_destructor_registration='target-pthread-key-create-only' if auto_tls else False,
        tls_distinct_destructor_limit=128 if auto_tls or auto_cpp_tls else 0,
        cpp_tls_registration='target-thread-atexit-imports' if auto_cpp_tls else False,
        cpp_tls_redirected_slots=sorted(hook_slots.get('__cxa_thread_atexit',[])+hook_slots.get('__cxa_thread_atexit_impl',[])),
        provider_relro=dict(va=delta+relro[3],bytes=relro[6],kernel_page_sizes=[4096,16384],before_business_constructors=True),
        thread_entries=entries, external_thread_registration_scope=(
            'declared-register-natives-callsites-and-entries' if sites and entries else
            'declared-register-natives-callsites' if sites else
            'declared-exports-and-jni-tables' if table_entries and thread_entries else
            'declared-static-jni-tables' if table_entries else 'declared-export-lookups' if entries else False),
        jni_table_rewritten_slots=sorted(table_slots),
        entry_bootstrap_frame_bytes=256 if entries else 0,
        external_jni_threads_registered=bool((entries or sites) and platform == 'android'), execution='not_verified')
