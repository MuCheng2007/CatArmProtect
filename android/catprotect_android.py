#!/usr/bin/env python3
"""Selected-function ARM64 ELF protection and transactional APK packaging.

SPDX-License-Identifier: GPL-3.0-only
The standalone backend includes the pinned, attributed myVMP fork.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0,str(ROOT))
from android.elf_metadata import DynamicMetadata, MetadataError
BACKEND = ROOT / "build/android-native/catprotect-arm64"
PROFILE = "integer-leaf-v1"
PROTECTION_MODES = ("mutation", "vm")
PAGE = 16384
EH = struct.Struct("<16sHHIQQQIHHHHHH")
PH = struct.Struct("<IIQQQQQQ")
SH = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")


class Rejected(ValueError):
    pass


def align(n, size=16):
    return (n + size - 1) & -size


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_slice(data, offset, size):
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise Rejected("ELF file range out of bounds")
    return data[offset:offset + size]


class Elf:
    def __init__(self, data, *, hardened=False):
        self.hardened=hardened
        self.data = bytes(data)
        if len(data) < EH.size:
            raise Rejected("truncated ELF")
        self.header = list(EH.unpack_from(data))
        h = self.header
        if h[0][:7] != b"\x7fELF\x02\x01\x01" or h[1] != 3 or h[2] != 183:
            raise Rejected("requires little-endian AArch64 ET_DYN shared object")
        if h[8] != EH.size or h[9] != PH.size or not 0 < h[10] < 256:
            raise Rejected("invalid ELF program header geometry")
        table = checked_slice(data, h[5], h[10] * PH.size)
        self.phdrs = [list(PH.unpack_from(table, i * PH.size)) for i in range(h[10])]
        if not hardened and any(p[0] == 0x6474e553 for p in self.phdrs):
            raise Rejected("GNU property/BTI/PAC inputs require a hardened entry backend; v1 rejects them")
        if hardened:
            properties=[p for p in self.phdrs if p[0]==0x6474e553]
            if len(properties)!=1:raise Rejected('hardened profile needs one GNU BTI property segment')
            p=properties[0];note=checked_slice(data,p[2],p[5])
            if len(note)!=32 or struct.unpack_from('<III',note)!=(4,16,5) or note[12:16]!=b'GNU\0' or struct.unpack_from('<II',note,16)!=(0xc0000000,4):
                raise Rejected('unsupported GNU property layout in hardened profile')
            flags,=struct.unpack_from('<I',note,24)
            if not flags&1 or flags&~3 or any(note[28:32]):raise Rejected('unsupported GNU BTI/PAC feature contract')
        self.loads = [p for p in self.phdrs if p[0] == 1]
        if not self.loads:
            raise Rejected("ELF has no PT_LOAD")
        previous = -1
        for p in self.loads:
            _, flags, off, va, _, size, mem, alignment = p
            if size > mem or va < previous or va + mem >= 1 << 64:
                raise Rejected("invalid or unsorted PT_LOAD")
            if alignment not in (0, 1) and (alignment & (alignment - 1)):
                raise Rejected("non-power-of-two PT_LOAD alignment")
            if (off - va) % PAGE or alignment < PAGE:
                raise Rejected("input PT_LOAD must already support 16 KiB pages; relink with -z max-page-size=16384")
            if flags & 3 == 3:
                raise Rejected("writable executable PT_LOAD rejected")
            checked_slice(data, off, size)
            previous = va + mem
        if any(p[0] == 3 for p in self.phdrs):
            raise Rejected("PT_INTERP executable is not a shared library")
        self.sections = []
        if h[12]:
            if h[11] != SH.size or h[12] >= 65535:
                raise Rejected("invalid section header geometry")
            table = checked_slice(data, h[6], h[12] * SH.size)
            self.sections = [SH.unpack_from(table, i * SH.size) for i in range(h[12])]
        try:
            self.metadata = DynamicMetadata(self.data,self.phdrs)
        except MetadataError as error:
            raise Rejected(str(error)) from error

    def offset(self, va, size):
        for p in self.loads:
            if p[3] <= va and va + size <= p[3] + p[5] and p[1] & 1:
                return p[2] + va - p[3]
        raise Rejected("selected function is outside executable file-backed memory")

    def symbol(self, name):
        found = set()
        for s in self.sections:
            if s[1] not in (2, 11):
                continue
            if s[9] != SYM.size or s[5] % SYM.size or s[6] >= len(self.sections):
                raise Rejected("invalid symbol table")
            string_section = self.sections[s[6]]
            strings = checked_slice(self.data, string_section[4], string_section[5])
            table = checked_slice(self.data, s[4], s[5])
            for offset in range(0, len(table), SYM.size):
                index, info, _, section, va, size = SYM.unpack_from(table, offset)
                if index >= len(strings):
                    raise Rejected("symbol name outside string table")
                label = strings[index:].split(b"\0", 1)[0].decode("utf-8", "replace")
                if label == name and info & 15 == 2 and section and size:
                    found.add((va, size))
        if len(found) != 1:
            raise Rejected(f"symbol {name!r} is missing, sizeless, or ambiguous; provide explicit va/size")
        return next(iter(found))

    def select(self, selections):
        if not self.sections:
            raise Rejected('Android profile requires section headers; sectionless metadata is diagnostic only')
        if not isinstance(selections, list):
            raise Rejected("function selections must be a list")
        regions = []
        for item in selections:
            if not isinstance(item, dict) or ("symbol" in item) == ("va" in item):
                raise Rejected("each function needs either a symbol or explicit va/size")
            if item.get("profile", PROFILE) != PROFILE:
                raise Rejected("unsupported protection profile")
            if "symbol" in item:
                va, size = self.symbol(item["symbol"])
                name = item["symbol"]
            else:
                va = int(str(item["va"]), 0)
                size = int(str(item["size"]), 0)
                name = item.get("name", f"region_{va:x}")
            if va % 4 or size % 4 or size < 8 or size > 65536:
                raise Rejected("function must be aligned, 8..65536 bytes, and contain room for an entry")
            off = self.offset(va, size)
            for (word,) in struct.iter_unpack("<I", self.data[off:off+size]):
                if not self.hardened and (word & 0xffffff3f == 0xd503241f or
                        word in (0xd503233f, 0xd503237f, 0xd50323bf, 0xd50323ff)):
                    raise Rejected("BTI/PAC function entry semantics are not supported in v1")
            if any(va < end and start < va + size for start, end in [(r[1], r[1]+r[2]) for r in regions]):
                raise Rejected("overlapping function selections")
            regions.append((name, va, size, off))
        # A direct branch from outside a region must never enter its destroyed tail.
        # Indirect interior entries cannot be inferred; callers must select complete
        # functions with ordinary ABI entry points, not arbitrary instruction windows.
        # An RX LOAD can also contain ELF headers, dynstr and other allocated
        # data. Those bytes are not A64 instructions even when executable.
        non_code=[(s[3],s[3]+s[5]) for s in self.sections if s[2]&2 and not s[2]&4]
        for p in self.loads:
            if not p[1] & 1:
                continue
            code = checked_slice(self.data, p[2], p[5])
            for offset in range(0, len(code)-3, 4):
                pc = p[3]+offset
                if any(va <= pc < va+size for _,va,size,_ in regions):
                    continue
                if any(start<=pc<end for start,end in non_code):continue
                word = struct.unpack_from("<I", code, offset)[0]
                if word & 0x7c000000 == 0x14000000:  # B / BL
                    bits, immediate = 26, word & 0x3ffffff
                elif word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
                    bits, immediate = 19, (word >> 5) & 0x7ffff
                elif word & 0x7e000000 == 0x36000000:
                    bits, immediate = 14, (word >> 5) & 0x3fff
                else:
                    continue
                if immediate & (1 << (bits-1)):
                    immediate -= 1 << bits
                target = pc + immediate*4
                if any(va < target < va+size for _,va,size,_ in regions):
                    raise Rejected(f"external direct branch enters selected function tail at 0x{target:x}")
        if not regions:
            raise Rejected("no function selected")
        try:
            self.metadata.require_safe(regions)
        except MetadataError as error:
            raise Rejected(str(error)) from error
        return regions


def wsl_path(path):
    p = Path(path).resolve()
    if not p.drive:
        raise Rejected("WSL backend requires an absolute Windows drive path")
    return "/mnt/" + p.drive[0].lower() + p.as_posix()[2:]


def emit_payload(backend, input_path, va, size, payload_va, seed, output, call_contract=None, a12=False, mode="vm", fp=False, atomic=False, hardened=False):
    if mode not in PROTECTION_MODES:raise Rejected("unknown protection mode")
    profile = (('fp-call-lab-v2' if call_contract is not None else 'fp-leaf-lab-v2') if fp else ('integer-call-lab-v1' if call_contract is not None else PROFILE))+('+a12' if a12 else '')+('+atomic' if atomic else '')+('+hardened' if hardened else '')+('+'+mode if mode!='vm' else '')
    args = [str(input_path), hex(va), hex(size), hex(payload_va), str(seed), str(output), profile]
    if os.name == "nt":
        command = ["wsl", "-d", "Ubuntu", "--", wsl_path(backend),
                   wsl_path(input_path), *args[1:5], wsl_path(output), profile]
    else:
        command = [str(backend), *args]
    if call_contract is not None:
        command.append(wsl_path(call_contract) if os.name=='nt' else str(call_contract))
    result = subprocess.run(command, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=120)
    if result.returncode:
        raise Rejected(result.stderr.strip() or "ARM64 backend rejected function")
    metadata = json.loads(result.stdout)
    blob = output.read_bytes()
    if metadata["payload_bytes"] != len(blob):
        raise Rejected("backend payload length mismatch")
    return blob, metadata


def inspect_bytes(data, selections, backend, workspace):
    """Inventory selected SO functions without publishing a modified binary."""
    report = dict(schema=1, profile=PROFILE, input_sha256=sha(data),
                  operation="inspect", target_verified=False, selected=len(selections),
                  eligible=0, rejected=0, functions=[])
    source = workspace / "inspect-input.so"
    source.write_bytes(data)
    try:
        elf = Elf(data)
    except Rejected as error:
        report.update(input_compatible=False, reason=str(error), rejected=len(selections))
        return report
    report['input_compatible'] = True
    report['elf_metadata'] = elf.metadata.report()
    accepted = []
    for item in selections:
        record = dict(selection=item, eligible=False, stages=dict(
            decode_only=None, modeled=None, runtime_implemented=None,
            profile_enabled=False, target_verified=False))
        try:
            name, va, size, _ = elf.select([item])[0]
            # Validate combined ranges too: independent success must not hide overlap.
            elf.select(accepted + [item])
            if os.name == 'nt':
                command = ['wsl', '-d', 'Ubuntu', '--', wsl_path(backend),
                           '--inspect', wsl_path(source), hex(va), hex(size)]
            else:
                command = [str(backend), '--inspect', str(source), hex(va), hex(size)]
            result = subprocess.run(command, capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=120)
            if result.returncode:
                raise Rejected(result.stderr.strip() or 'backend inspection failed')
            record.update(json.loads(result.stdout), name=name, va=va, size=size)
            record['eligible'] = record['stages']['profile_enabled'] is True
            if record['eligible']:
                accepted.append(item)
        except (Rejected, ValueError, KeyError, subprocess.SubprocessError) as error:
            record['reason'] = str(error)
        report['functions'].append(record)
        report['eligible' if record['eligible'] else 'rejected'] += 1
    report['coverage_bytes'] = sum(r.get('size',0) for r in report['functions'] if r['eligible'])
    return report


def validate_entry(metadata, va, target, span):
    """Decode backend output independently before overwriting original code."""
    if 'entry_hex' not in metadata:
        raise Rejected('backend lacks typed entry planning')
    try:
        entry = bytes.fromhex(metadata['entry_hex'])
        kind, scratch = metadata['entry_kind'], metadata['entry_scratch']
        if (len(entry) != metadata['entry_size'] or len(entry) > span or
                metadata['entry_position_independent'] is not True):
            raise ValueError('invalid entry geometry/PIC policy')
        def signed(value, bits):
            return value - (1 << bits) if value & (1 << (bits-1)) else value
        if kind == 'b26' and len(entry) == 4 and scratch == -1:
            word, = struct.unpack('<I', entry)
            if word >> 26 != 5 or va + signed(word & 0x3ffffff, 26)*4 != target:
                raise ValueError('invalid direct branch')
        elif kind == 'adrp-add-br' and len(entry) == 12 and scratch in (16, 17):
            page, add, branch = struct.unpack('<III', entry)
            if (page & 0x9f00001f != 0x90000000 | scratch or
                    add & 0xffc003ff != 0x91000000 | scratch << 5 | scratch or
                    branch != 0xd61f0000 | scratch << 5):
                raise ValueError('invalid page branch operands')
            immediate = ((page >> 29) & 3) | ((page >> 5) & 0x7ffff) << 2
            resolved = (va & ~4095) + signed(immediate, 21)*4096 + ((add >> 10) & 4095)
            if resolved != target:
                raise ValueError('page branch target mismatch')
        else:
            raise ValueError('unsupported shared-object entry')
        return entry
    except (ValueError, KeyError, TypeError, struct.error) as error:
        raise Rejected('backend entry verification failed: ' + str(error)) from error


def validate_mutation(metadata,blob,original,source,destination,seed):
    if __package__:
        from . import native_mutation
    else:
        from android import native_mutation
    try:native_mutation.validate(metadata,blob,original,source,destination,seed)
    except (KeyError,ValueError,TypeError,struct.error) as error:raise Rejected('native mutation verification failed: '+str(error)) from error


def validate_runtime_layout(metadata, blob):
    """Check the emitted relative table and every legal landing gate independently."""
    try:
        if metadata['runtime_dispatch'] not in ('relative-table-v1','relative-threaded-v1'):raise ValueError('unsupported runtime dispatch')
        size,table,begin,end=[metadata[name] for name in ('runtime_bytes','dispatch_table_offset','dispatch_gates_begin','dispatch_gates_end')]
        banks=metadata.get('dispatch_banks',1);stride=metadata.get('dispatch_bank_stride',1)
        if banks not in (1,4) or type(stride) is not int or not 0<stride<=255 or stride%2!=1:raise ValueError('invalid slot banks')
        if any(type(value) is not int for value in (size,table,begin,end)) or not 0<=begin<=end==table or begin%8 or table+1024*banks!=size or size+32>len(blob):
            raise ValueError('invalid dispatch geometry')
        handlers=metadata['runtime_handlers'];slots={};gates=set()
        def signed(value,bits):return value-(1<<bits) if value&(1<<(bits-1)) else value
        for handler in handlers:
            slot,gate,body=handler['physical'],handler['gate'],handler['body'];first=handler['branch_first']
            if (any(type(value) is not int for value in (slot,gate,body)) or type(first) is not bool or
                    not 0<=slot<256 or slot in slots or gate in gates or not begin<=gate<end or (gate-begin)%8 or not 0<=body<begin or body%4):
                raise ValueError('invalid handler entry')
            branch_at=gate+(0 if first else 4);nop_at=gate+(4 if first else 0)
            branch,=struct.unpack_from('<I',blob,branch_at);nop,=struct.unpack_from('<I',blob,nop_at)
            if branch>>26!=5 or branch_at+signed(branch&0x3ffffff,26)*4!=body or nop!=(0xd50324df if metadata.get('hardened_bti') else 0xd503201f):
                raise ValueError('handler gate does not target recorded body')
            slots[slot]=gate;gates.add(gate)
        if len(gates)*8!=end-begin:raise ValueError('unaccounted handler gates')
        for bank in range(banks):
            base=table+bank*1024
            for slot in range(256):
                canonical=slot^((bank*stride)&255)
                offset,=struct.unpack_from('<i',blob,base+slot*4)
                if (canonical not in slots and offset!=0) or (canonical in slots and base+offset!=slots[canonical]):
                    raise ValueError('relative bank table does not target the assigned entry')
        if banks==4:
            role=metadata['runtime_role_layout'];registers=metadata['runtime_role_registers']
            spec_path=ROOT/'android/backend/codegen/layout_spec.json';spec=json.loads(spec_path.read_text())
            if metadata['runtime_layout_spec_sha256']!=sha(spec_path.read_bytes()):raise ValueError('runtime layout specification mismatch')
            if type(role) is not int or not 0<=role<4 or registers!=spec['roles'][role]:raise ValueError('invalid runtime register role map')
            for tail in metadata['runtime_threaded_tails']:
                at,literal,target=tail['code'],tail['literal'],tail['target']
                if not 0<=at or at+16>begin or not 0<=literal<begin or literal%4 or not 0<=target<begin or target%4:raise ValueError('invalid threaded tail geometry')
                adr,load,add,branch=struct.unpack_from('<IIII',blob,at);addr,targ=registers[6],registers[7]
                immediate=((adr>>29)&3)|(((adr>>5)&0x7ffff)<<2)
                if (adr&0x9f00001f!=0x10000000|addr or at+signed(immediate,21)!=literal or
                    load!=0xb9800000|addr<<5|targ or add!=0x8b000000|targ<<16|addr<<5|targ or branch!=0xd61f0000|targ<<5):
                    raise ValueError('threaded tail instruction contract mismatch')
                delta,=struct.unpack_from('<i',blob,literal)
                if literal+delta!=target:raise ValueError('threaded tail relative target mismatch')

    except (KeyError,ValueError,TypeError,struct.error) as error:
        raise Rejected('backend dispatch verification failed: '+str(error)) from error


def validate_codec_layout(metadata, blob):
    try:
        if metadata['field_codec']!='arx-field-v1':raise ValueError('unsupported field codec')
        expected=sha((ROOT/'android/backend/codec/spec.json').read_bytes())
        if metadata['codec_spec_sha256']!=expected:raise ValueError('field codec specification mismatch')
        code=metadata['runtime_bytes'];size,_,_,blocks,_,_,profiles=struct.unpack_from('<IIIIIQI',blob,code)
        if not 0<size<=65504 or profiles not in (0,2) or blocks>size:raise ValueError('invalid codec header')
        if profiles:
            descriptor_at=code+32+blocks*8+520
            for owner in range(2):
                descriptor=blob[descriptor_at+320*owner:descriptor_at+320*(owner+1)]
                if len(descriptor)!=320 or sorted(descriptor[:33])!=list(range(33)) or sorted(descriptor[312:316])!=list(range(4)) or descriptor[316]>15 or any(descriptor[33:40])+any(descriptor[317:]):raise ValueError('invalid integer state descriptor')
            if struct.unpack_from('<Q',blob,descriptor_at+640)[0]:raise ValueError('production state trace pointer must be zero')
        controls_at=code+32+blocks*4+256+(blocks*4+profiles*4+profiles*256+648 if profiles else 0)
        threaded=metadata.get('runtime_dispatch')=='relative-threaded-v1'
        bitmap_at=controls_at+(size*8 if threaded else 0)+4
        bitmap_bytes=(size+7)//8;start=bitmap_at+bitmap_bytes
        if metadata['bytecode_offset']!=start or metadata['bytecode_bytes']!=size or metadata['codec_bitmap_bytes']!=bitmap_bytes or start+size!=len(blob):
            raise ValueError('codec range mismatch')
        if struct.unpack_from('<I',blob,bitmap_at-4)[0]!=0x43460001:raise ValueError('field codec format marker mismatch')
        bitmap=blob[bitmap_at:start]
        if not bitmap[0]&1 or sum(byte.bit_count() for byte in bitmap)!=metadata['codec_instruction_count']:
            raise ValueError('instruction-boundary inventory mismatch')
        if size%8 and bitmap[-1]>>(size%8):raise ValueError('out-of-range instruction bit')
        if metadata.get('dispatch_banks')==4:
            records=metadata['runtime_instruction_slots'];seen=set();handlers={h['physical']:h['gate'] for h in metadata['runtime_handlers']}
            for record in records:
                pc,slot=record['pc'],record['slot']
                if type(pc) is not int or not 0<=pc<size or pc in seen or slot not in handlers or not bitmap[pc//8]&(1<<(pc%8)):raise ValueError('invalid instruction dispatch record')
                seen.add(pc)
                if threaded:
                    prefix,suffix=struct.unpack_from('<ii',blob,controls_at+pc*8)
                    if controls_at+pc*8+prefix!=handlers[slot] or controls_at+pc*8+8+suffix!=handlers[slot]:raise ValueError('invalid pre/post relative transfer')
            if len(seen)!=metadata['codec_instruction_count']:raise ValueError('missing instruction dispatch records')
            if threaded:
                for pc in range(size):
                    if pc not in seen and blob[controls_at+pc*8:controls_at+pc*8+8]!=bytes(8):raise ValueError('transfer attached to non-instruction byte')
        previous=0
        for at in range(blocks):
            end,=struct.unpack_from('<I',blob,code+32+at*4)
            if not previous<end<=size or not bitmap[previous//8]&(1<<(previous%8)):raise ValueError('invalid CFG block boundary')
            previous=end
        if blocks and previous!=size:raise ValueError('CFG blocks do not cover payload')
    except (KeyError,ValueError,TypeError,IndexError,struct.error) as error:
        raise Rejected('backend field-codec verification failed: '+str(error)) from error


def validate_tail(metadata, span):
    try:
        tail=bytes.fromhex(metadata['entry_tail_hex'])
        if len(tail)!=span-metadata['entry_size'] or len(tail)%4:
            raise ValueError('tail geometry mismatch')
        if any(word&0xffe0001f!=0xd4200000 for word, in struct.iter_unpack('<I',tail)):
            raise ValueError('tail contains a non-BRK instruction')
        return tail
    except (KeyError,ValueError,TypeError,struct.error) as error:
        raise Rejected('backend erasure verification failed: '+str(error)) from error


def allocate_near(va, size, occupied):
    """Reserve page-aligned RX space in a real virtual-address hole, within B26."""
    if not 0<=va<1<<64 or size<=0 or size%PAGE or any(not 0<=a<=b<=1<<64 for a,b in occupied):
        raise Rejected('invalid near RX placement geometry')
    low=max(PAGE,va-(1<<27));high=min((1<<64)-size,va+(1<<27)-4)
    candidate=align(low,PAGE)
    for begin,end in sorted(occupied):
        if end<=candidate:continue
        if candidate+size<=begin:break
        candidate=align(end,PAGE)
    if candidate>high or candidate+size>=1<<64:
        raise Rejected('no free near RX range within direct B reach')
    occupied.append((candidate,candidate+size))
    return candidate


def protect_bytes(data, selections, backend, workspace, *, lab_contract_files=None,
                  legacy_backend=False, a12=False, mode="vm", fp=False, atomic=False, hardened=False):
    if mode not in PROTECTION_MODES:raise Rejected("unknown protection mode")
    elf = Elf(data,hardened=hardened)
    regions = elf.select(selections)
    headers = [p.copy() for p in elf.phdrs]
    if not any(p[0] == 6 for p in headers):
        headers.insert(0, [6, 4, 0, 0, 0, 0, 0, 8])
    va_base = align(max(p[3] + p[6] for p in elf.loads), PAGE)
    # A conservative per-function upper bound. Current bytecode/frame capacities
    # are much smaller; bound enforcement below keeps this preplanning sound.
    slot=(1<<18) if mode=="mutation" else (1<<20)
    near={}
    hint=align((len(headers)+1+len(regions))*PH.size)
    if va_base+hint+len(regions)*slot>=1<<64:
        raise Rejected('appended RX address overflow')
    occupied=[(p[3]&-PAGE,align(p[3]+p[6],PAGE)) for p in elf.loads]
    occupied.append((va_base,va_base+hint+len(regions)*slot))
    for index,(_,va,size,_) in enumerate(regions):
        target=va_base+hint+index*slot
        if ((size<12 or mode=="mutation") and target-va>=1<<27) or (target>>12)-(va>>12)>=1<<20:
            near[index]=allocate_near(va,slot,occupied)
    count = len(headers) + 1 + len(near)
    if count >= 256:
        raise Rejected("too many program headers")
    file_base = align(len(data), PAGE)
    cursor = align(count * PH.size)
    input_path = workspace / "input.so"
    input_path.write_bytes(data)
    payloads, records, near_payloads = [], [], []
    for index, (name, va, size, off) in enumerate(regions):
        payload_va = near.get(index,va_base + cursor)
        # random nonzero profile seed per selected function, recorded for replay.
        seed = secrets.randbelow(0xffffffff) + 1
        blob, metadata = emit_payload(backend, input_path, va, size, payload_va, seed,
                                      workspace / f"payload-{index}.bin",
                                      None if lab_contract_files is None else lab_contract_files[name], a12=a12, **({"mode":mode} if mode!="vm" else {}), **({"fp":True} if fp else {}), **({"atomic":True} if atomic else {}), **({"hardened":True} if hardened else {}))
        if legacy_backend and 'entry_hex' not in metadata:
            # Historical runtime counterexamples only; never exposed by the CLI.
            command = [str(BACKEND), '--entry', hex(va), hex(payload_va), str(size), 'pie']
            if os.name == 'nt':
                command = ['wsl', '-d', 'Ubuntu', '--', wsl_path(BACKEND), *command[1:]]
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
            if result.returncode:
                raise Rejected(result.stderr.strip() or 'legacy test entry planning failed')
            metadata.update({k:v for k,v in json.loads(result.stdout).items() if k.startswith('entry_')})
        validate_entry(metadata, va, payload_va, size)
        validate_tail(metadata,size)
        if not legacy_backend:
            if metadata.get("protection_mode","vm")!=mode:raise Rejected("backend did not execute requested mode")
            validate_mutation(metadata,blob,data[off:off+size],va,payload_va,seed)
            if mode!="mutation":
                validate_runtime_layout(metadata,blob)
                validate_codec_layout(metadata,blob)
        if len(blob)>slot:
            raise Rejected('payload exceeds reserved placement bound')
        if index in near:near_payloads.append((index,payload_va,blob))
        else:payloads.append((cursor, blob))
        records.append(dict(name=name, va=va, size=size, offset=off,
                            payload_va=payload_va, payload_offset=file_base+cursor,
                            placement='near-rx-payload' if index in near else 'appended-rx',
                            seed=seed, **metadata))
        if index not in near:cursor = align(cursor + len(blob))
    segment = bytearray(cursor)
    for offset, blob in payloads:
        segment[offset:offset+len(blob)] = blob
    headers.append([1, 5, file_base, va_base, va_base, len(segment), len(segment), PAGE])
    extra_end=align(file_base+len(segment),PAGE)
    extra=[]
    for index,va,blob in near_payloads:
        headers.append([1,5,extra_end,va,va,len(blob),len(blob),PAGE])
        records[index]['payload_offset']=extra_end;extra.append((extra_end,blob))
        extra_end=align(extra_end+len(blob),PAGE)
    load_order=iter(sorted((p for p in headers if p[0]==1),key=lambda p:p[3]))
    headers=[next(load_order) if p[0]==1 else p for p in headers]
    for p in headers:
        if p[0] == 6:
            p[1:] = [4, file_base, va_base, va_base, count*PH.size, count*PH.size, 8]
    for index, p in enumerate(headers):
        PH.pack_into(segment, index*PH.size, *p)
    output = bytearray(data)
    output.extend(b"\0" * (file_base-len(output)))
    output.extend(segment)
    for offset,blob in extra:
        output.extend(bytes(offset-len(output)));output.extend(blob)
    h = elf.header.copy()
    h[5], h[10] = file_base, count
    EH.pack_into(output, 0, *h)
    for r in records:
        entry = validate_entry(r, r['va'], r['payload_va'], r['size'])
        output[r['offset']:r['offset']+len(entry)] = entry
        output[r['offset']+len(entry):r['offset']+r['size']]=validate_tail(r,r['size'])
    verified = Elf(output,hardened=hardened)
    try:
        elf.metadata.verify_preserved(verified.metadata)
    except MetadataError as error:
        raise Rejected(str(error)) from error
    if verified.header[10] != count or verified.header[5] != file_base:
        raise Rejected("output program header verification failed")
    for r in records:
        entry = validate_entry(r, r['va'], r['payload_va'], r['size'])
        if output[r['offset']:r['offset']+len(entry)] != entry:
            raise Rejected('entry write verification failed')
        tail = output[r["offset"]+len(entry):r["offset"]+r["size"]]
        if any((w[0] & 0xffe0001f) != 0xd4200000 for w in struct.iter_unpack("<I", tail)):
            raise Rejected("original-code erasure verification failed")
    return bytes(output), dict(schema=1, profile='integer-call-lab-v1' if lab_contract_files is not None else PROFILE,
        experimental=lab_contract_files is not None, input_sha256=sha(data),
        output_sha256=sha(output), protection_mode=mode, page_alignment=PAGE, functions=records,
        original_bytes_embedded=mode=="mutation", execution="not_verified",
        elf_metadata=elf.metadata.report(),metadata_preserved=True)


def publish(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temporary = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.link(temporary, path)  # atomic create, never overwrite an existing artifact
    finally:
        temporary.unlink(missing_ok=True)


def publish_pair(output, data, report):
    sidecar = Path(str(output) + ".protection.json")
    if output.exists() or sidecar.exists():
        raise Rejected("output or protection report already exists")
    publish(sidecar, (json.dumps(report, indent=2, ensure_ascii=False)+"\n").encode())
    try:
        publish(output, data)
    except BaseException:
        sidecar.unlink(missing_ok=True)
        raise


def check_zip(z):
    names = set()
    for info in z.infolist():
        p = PurePosixPath(info.filename)
        if (info.filename in names or p.is_absolute() or ".." in p.parts or
                "\\" in info.orig_filename or ":" in info.filename or info.flag_bits & 1):
            raise Rejected("unsafe, duplicate or encrypted APK entry")
        names.add(info.filename)
    if "AndroidManifest.xml" not in names:
        raise Rejected("APK has no manifest")


def protect_apk(input_path, selections, backend, workspace, build_tools,
                java, keystore, alias, password_env, *, a12=False, mode="vm", library_protector=None):
    unsigned = workspace / "unsigned.apk"
    reports = {}
    with zipfile.ZipFile(input_path) as src, zipfile.ZipFile(unsigned, "w") as dst:
        check_zip(src)
        names = set(src.namelist())
        if not isinstance(selections, dict) or not selections or not set(selections) <= names:
            raise Rejected("selected native libraries missing from APK")
        for name in selections:
            if not name.startswith("lib/arm64-v8a/") or not name.endswith(".so"):
                raise Rejected("only lib/arm64-v8a/*.so may be selected")
        for info in src.infolist():
            upper = info.filename.upper()
            # APK v1 signatures become invalid after mutation; v2/v3 signing block
            # is removed by rebuilding the ZIP. Other META-INF resources survive.
            if upper.startswith("META-INF/") and (upper.endswith((".SF", ".RSA", ".DSA", ".EC")) or
                                                      upper == "META-INF/MANIFEST.MF"):
                continue
            data = src.read(info)
            if info.filename in selections:
                work = workspace / ("lib-" + str(len(reports)))
                work.mkdir()
                if library_protector is None:
                    data, reports[info.filename] = protect_bytes(data, selections[info.filename], backend, work,a12=a12,mode=mode)
                else:
                    data, reports[info.filename] = library_protector(data,selections[info.filename],backend,work)
            # All native libraries are stored to support extractNativeLibs=false.
            if info.filename.startswith("lib/") and info.filename.endswith(".so"):
                Elf(data,hardened=bool(reports.get(info.filename,{}).get('hardened_bti'))) if info.filename.startswith("lib/arm64-v8a/") else None
                info.compress_type = zipfile.ZIP_STORED
            dst.writestr(info, data)
    aligned, signed = workspace/"aligned.apk", workspace/"signed.apk"
    suffix = ".exe" if os.name == "nt" else ""
    zipalign = build_tools / ("zipalign" + suffix)
    signer = build_tools / "lib/apksigner.jar"
    subprocess.run([str(zipalign), "-P", "16", "-f", "4", str(unsigned), str(aligned)], check=True)
    if not os.environ.get(password_env):
        raise Rejected(f"signing password environment variable is not set: {password_env}")
    subprocess.run([str(java), "-jar", str(signer), "sign", "--ks", str(keystore),
                    "--ks-key-alias", alias, "--ks-pass", "env:"+password_env,
                    "--key-pass", "env:"+password_env, "--out", str(signed), str(aligned)], check=True)
    subprocess.run([str(java), "-jar", str(signer), "verify", "--verbose", str(signed)], check=True)
    subprocess.run([str(zipalign), "-c", "-P", "16", "4", str(signed)], check=True)
    result = signed.read_bytes()
    return result, dict(schema=1, input_sha256=sha(input_path.read_bytes()), output_sha256=sha(result),
                        libraries=reports, signing="verified", zip_alignment=16384,
                        execution="not_verified", dex_protection=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", type=Path, default=BACKEND)
    sub = parser.add_subparsers(dest="command", required=True)
    so = sub.add_parser("so", help="protect selected integer leaf functions")
    so.add_argument("input", type=Path)
    so.add_argument("output", type=Path)
    so.add_argument("--symbol", action="append", default=[])
    so.add_argument("--region", action="append", default=[], help="VA:SIZE in hex or decimal")
    inspect = sub.add_parser("inspect", help="report SO selection capabilities; never protects or signs")
    inspect.add_argument("input", type=Path)
    inspect.add_argument("output", type=Path, help="new JSON report; existing files are preserved")
    inspect.add_argument("--symbol", action="append", default=[])
    inspect.add_argument("--region", action="append", default=[])
    apk = sub.add_parser("apk", help="protect libraries, align, sign and verify an APK")
    apk.add_argument("input", type=Path)
    apk.add_argument("output", type=Path)
    apk.add_argument("--selection", type=Path, required=True)
    apk.add_argument("--build-tools", type=Path, required=True)
    apk.add_argument("--java", type=Path, required=True)
    apk.add_argument("--keystore", type=Path, required=True)
    apk.add_argument("--alias", required=True)
    apk.add_argument("--password-env", required=True)
    apk.add_argument("--a12",action="store_true",help="enable integer sibling states and native fusion")
    for command in (so,apk):command.add_argument("--mode",choices=PROTECTION_MODES,default="vm")
    so.add_argument("--a12",action="store_true",help="enable integer sibling state bridges and bounded native fusion")
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise Rejected("input must not be overwritten")
        if not args.backend.is_file():
            raise Rejected("backend missing; run android/backend/build.sh in Ubuntu first")
        args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="catprotect-", dir=args.output.resolve().parent) as tmp:
            workspace = Path(tmp)
            if args.command in ("so", "inspect"):
                selections = [{"symbol": name} for name in args.symbol]
                for region in args.region:
                    va, size = region.split(":", 1)
                    selections.append(dict(va=va, size=size))
                if args.command == 'inspect':
                    report = inspect_bytes(args.input.read_bytes(), selections, args.backend, workspace)
                    publish(args.output, (json.dumps(report,indent=2)+'\n').encode('utf-8'))
                    print(json.dumps(dict(report=str(args.output),eligible=report['eligible'],
                                          rejected=report['rejected'])))
                    return 0 if report['eligible'] else 2
                data, report = protect_bytes(args.input.read_bytes(), selections, args.backend, workspace,a12=args.a12,mode=args.mode)
            else:
                config = json.loads(args.selection.read_text(encoding="utf-8-sig"))
                if not isinstance(config, dict) or config.get("schema") != 1:
                    raise Rejected("selection schema must be 1")
                data, report = protect_apk(args.input, config["libraries"], args.backend, workspace,
                    args.build_tools, args.java, args.keystore, args.alias, args.password_env,a12=args.a12,mode=args.mode)
            publish_pair(args.output, data, report)
        print(json.dumps(dict(output=str(args.output), report=str(args.output)+".protection.json")))
        return 0
    except (Rejected, OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as e:
        print(f"protection rejected: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
