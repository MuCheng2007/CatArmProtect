"""Call-site declarations checked against pinned AOSP / installed NDK JNI."""
import hashlib
import json
from pathlib import Path
import re
import struct


def reference_header():
    directory=Path(__file__).resolve().parent/'vendor/android-jni'
    header=directory/'jni.h';info=json.loads((directory/'UPSTREAM.json').read_text())
    if hashlib.sha256(header.read_bytes()).hexdigest()!=info['sha256']:
        raise ValueError('pinned AOSP JNI reference header changed')
    return header


def verify_header(header):
    text=header.read_text();table=text.split('struct JNINativeInterface {',1)[1].split('\n};',1)[0]
    names=re.findall(r'void\*\s+(reserved\d);|\(\*(\w+)\)\s*\(',table)
    names=[a or b for a,b in names]
    expected={4:'GetVersion',17:'ExceptionClear',168:'GetStringUTFLength',169:'GetStringUTFChars',170:'ReleaseStringUTFChars',171:'GetArrayLength',184:'GetByteArrayElements',192:'ReleaseByteArrayElements',228:'ExceptionCheck'}
    assert all(names[slot]==name for slot,name in expected.items()),[(s,n,names[s]) for s,n in expected.items()]
    return expected


def selection(lab,data,symbol="cp_jni_utf",expected=None,arguments=None,stack_failure=False):
    from android.jni_contracts import JNI_SIGNATURES
    elf=lab.cp.Elf(data);va,size=elf.symbol(symbol);off=elf.offset(va,size)
    words=struct.unpack_from('<'+'I'*(size//4),data,off);sites=[]
    expected={17,168,169,170,228} if expected is None else expected
    # This controlled fixture loads each native target from a literal JNIEnv
    # slot near its BLR. Reject the fixture if the compiler changes that shape.
    for i,word in enumerate(words):
        if word&0xfffffc1f not in (0xd61f0000,0xd63f0000):continue
        reg=(word>>5)&31;matches=[]
        for w in reversed(words[max(0,i-12):i]):
            if w&0xffc0001f==0xf9400000|reg:
                slot=(w>>10)&4095
                if slot in expected:matches.append(slot)
                break
        assert len(matches)==1,(i,reg,matches)
        slot=matches[0];args,result=JNI_SIGNATURES[slot]
        sites.append(dict(offset=hex(i*4),target=dict(jni_slot=slot),signature=dict(arguments=list(args),result=result)))
    assert {s['target']['jni_slot'] for s in sites}==expected
    if stack_failure:
        failures=[]
        for i,w in enumerate(words):
            if w&0xfc000000!=0x94000000:continue
            imm=w&0x3ffffff
            if imm&(1<<25):imm-=1<<26
            target=va+i*4+imm*4
            adrp,ldr,add,br=struct.unpack_from('<IIII',data,elf.offset(target,16))
            assert adrp&0x9f00001f==0x90000010 and ldr&0xffc003ff==0xf9400211 and br==0xd61f0220
            page=((adrp>>5)&0x7ffff)<<2 | ((adrp>>29)&3)
            if page&(1<<20):page-=1<<21
            got=(target&~4095)+(page<<12)+(((ldr>>10)&4095)*8)
            assert any(r['target']==got and r['type']==1026 and elf.metadata.symbols[r['symbol']]['name']=='__stack_chk_fail' for r in elf.metadata.relocations)
            failures.append(dict(offset=hex(i*4),target=hex(target),signature=dict(arguments=[],result='void'),noreturn=True))
        assert len(failures)==1
        sites+=failures
    return dict(signature=dict(arguments=['pointer','pointer'] if arguments is None else arguments,result='u64'),calls=sites)
