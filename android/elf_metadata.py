"""Conservative ELF64 dynamic metadata reader; addresses always remain unchanged.

Sources: gABI dynamic/RELR tables; NDK sysroot elf.h dynamic tag definitions.
Android APS2 is identified and refused until a validated decoder is available.
SPDX-License-Identifier: GPL-3.0-only
"""
import hashlib
import struct


class MetadataError(ValueError):
    pass


class DynamicMetadata:
    LIMIT = 1000000

    def __init__(self, data, phdrs):
        self.data = data
        self.phdrs = phdrs
        self.loads = [p for p in phdrs if p[0] == 1]
        self.spans = []
        self.tags = {}
        self.entries = []
        self.relocations = []
        self.formats = []
        self.blockers = []
        self.symbols = []
        self.versions = dict(definitions=[], requirements=[], versym_count=0)
        self.tls = []
        for p in phdrs:
            if p[0] == 7:
                if p[5] > p[6] or p[7] and p[7] & (p[7]-1):
                    self.fail('invalid PT_TLS geometry')
                self.file_range(p[2], p[5], 'PT_TLS')
                if p[5] and self.location(p[3], p[5]) != p[2]:
                    self.fail('PT_TLS file/VA mismatch')
                self.tls.append(dict(va=p[3], file_size=p[5], memory_size=p[6], alignment=p[7]))
        dynamic = [p for p in phdrs if p[0] == 2]
        if len(dynamic) > 1:
            self.fail('multiple PT_DYNAMIC segments')
        if not dynamic:
            return
        p = dynamic[0]
        if p[5] % 16 or p[5] > p[6] or p[5] // 16 > self.LIMIT:
            self.fail('invalid PT_DYNAMIC geometry')
        table = self.file_range(p[2], p[5], 'PT_DYNAMIC')
        if self.location(p[3], p[5]) != p[2]:
            self.fail('PT_DYNAMIC file/VA mismatch')
        terminated = False
        for tag, value in struct.iter_unpack('<qQ', table):
            self.entries.append((tag, value))
            if tag == 0:
                terminated = True
                break
            if tag != 1 and tag in self.tags:
                self.fail(f'duplicate dynamic tag {tag:#x}')
            self.tags[tag] = value
        if not terminated:
            self.fail('PT_DYNAMIC missing DT_NULL')
        t = self.tags
        for count_tag,address in ((0x6ffffff9,7),(0x6ffffffa,17)):
            if count_tag in t and address not in t:self.fail('relative count without relocation table')
        if 22 in t or t.get(30, 0) & 4:
            self.blockers.append('text relocations are not supported')
        self.strings = self.read_pair(5, 10, 'DT_STRTAB')
        self.needed = [self.string(value) for tag, value in self.entries if tag == 1]
        self.read_symbols()
        for address, size, entry, width, name in ((7,8,9,24,'RELA'),(17,18,19,16,'REL')):
            if address in t or size in t:
                if t.get(entry) != width:
                    self.fail(f'invalid {name} entry size')
                table=self.read_pair(address,size,name)
                prefix_count=t.get(0x6ffffff9 if name=='RELA' else 0x6ffffffa,0)
                if prefix_count>len(table)//width:
                    self.fail(f'{name} relative prefix count exceeds table')
                for off in range(0,prefix_count*width,width):
                    if struct.unpack_from('<Q',table,off+8)[0]!=1027:
                        self.fail(f'{name} relative prefix has non-relative relocation')
                self.read_relocations(table, width, name)
        if 23 in t or 2 in t:
            if t.get(20) not in (7,17):
                self.fail('invalid DT_PLTREL')
            width = 24 if t[20] == 7 else 16
            self.read_relocations(self.read_pair(23,2,'JMPREL'), width, 'JMPRELA' if width==24 else 'JMPREL')
        for address,size,entry,name in ((36,35,37,'RELR'),(0x6fffe000,0x6fffe001,0x6fffe003,'ANDROID_RELR')):
            if address in t or size in t:
                if t.get(entry) != 8:
                    self.fail(f'invalid {name} entry size')
                self.read_relr(self.read_pair(address,size,name), name)
        for address,size,name in ((0x6000000f,0x60000010,'ANDROID_REL_APS2'),
                                  (0x60000011,0x60000012,'ANDROID_RELA_APS2')):
            if address in t or size in t:
                packed = self.read_pair(address,size,name)
                if not packed.startswith(b'APS2'):
                    self.fail(f'invalid {name} header')
                self.formats.append(dict(format=name,status='recognized_not_decoded',bytes=len(packed)))
                self.blockers.append(f'{name} packed relocations require a validated decoder')
        for address,size,label in ((25,27,'INIT_ARRAY'),(26,28,'FINI_ARRAY'),(32,33,'PREINIT_ARRAY')):
            if address in t or size in t:
                array = self.read_pair(address,size,label)
                if len(array)%8:
                    self.fail(f'invalid {label} size')
        for tag,label in ((12,'DT_INIT'),(13,'DT_FINI')):
            if t.get(tag):
                self.read(t[tag],4,label)
        if t.get(3):
            self.read(t[3],8,'DT_PLTGOT')
        self.read_versions()

    @staticmethod
    def fail(reason):
        raise MetadataError('ELF metadata: '+reason)

    def file_range(self, offset, size, label):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data)-offset:
            self.fail(label+' file range out of bounds')
        if len(self.spans)>=self.LIMIT:self.fail('metadata work limit exceeded')
        self.spans.append((offset,size,label))
        return self.data[offset:offset+size]

    def location(self, va, size, memory=False):
        if va < 0 or size < 0 or va+size > 1<<64:
            self.fail('VA overflow')
        matches=[p for p in self.loads if p[3] <= va and va+size <= p[3]+p[6 if memory else 5]]
        if len(matches)!=1:
            self.fail(f'unmapped or ambiguous VA range {va:#x}+{size:#x}')
        return matches[0][2]+va-matches[0][3]

    def read(self, va, size, label):
        return self.file_range(self.location(va,size),size,label)

    def read_pair(self,address,size,label):
        if address not in self.tags or size not in self.tags:
            self.fail(label+' missing address/size pair')
        return self.read(self.tags[address],self.tags[size],label)

    def string(self, index):
        if index >= len(self.strings):
            self.fail('string offset out of bounds')
        end=self.strings.find(b'\0',index)
        if end<0:
            self.fail('unterminated dynamic string')
        return self.strings[index:end].decode('utf-8','replace')

    def read_symbols(self):
        t=self.tags
        counts=[]
        if 4 in t:
            buckets,count=struct.unpack('<II',self.read(t[4],8,'HASH header'))
            if count>self.LIMIT or buckets>self.LIMIT:
                self.fail('HASH count exceeds limit')
            self.read(t[4],8+4*(buckets+count),'HASH')
            counts.append(count)
        if 0x6ffffef5 in t:
            va=t[0x6ffffef5]
            buckets,first,bloom,_=struct.unpack('<IIII',self.read(va,16,'GNU_HASH header'))
            if max(buckets,first,bloom)>self.LIMIT or not bloom or not buckets:
                self.fail('invalid GNU_HASH counts')
            prefix=16+8*bloom+4*buckets
            raw=self.read(va,prefix,'GNU_HASH prefix')
            values=struct.unpack_from('<'+'I'*buckets,raw,16+8*bloom)
            if any(v and v<first for v in values):
                self.fail('GNU_HASH bucket below symbol offset')
            last=max(values)
            count=first
            if last:
                if last>self.LIMIT:
                    self.fail('GNU_HASH bucket exceeds limit')
                index=last
                while index<self.LIMIT:
                    chain=struct.unpack('<I',self.read(va+prefix+4*(index-first),4,'GNU_HASH chain'))[0]
                    index+=1
                    if chain&1:break
                else:self.fail('unterminated GNU_HASH chain')
                count=index
                self.read(va,prefix+4*(count-first),'GNU_HASH')
            # SysV may include symbols not hashed by GNU; it remains authoritative.
            if counts and count>counts[0]:self.fail('inconsistent dynamic hash symbol counts')
            if not counts:counts.append(count)
        if 39 in t:
            if t[39]%24:self.fail('invalid DT_SYMTABSZ')
            count=t[39]//24
            if counts and counts[0]!=count:self.fail('inconsistent DT_SYMTABSZ')
            counts=[count]
        if 6 not in t:
            if counts:self.fail('hash table without DT_SYMTAB')
            return
        if t.get(11)!=24 or not counts or counts[0]>self.LIMIT:
            self.fail('DT_SYMTAB requires valid entry size and bounded symbol count')
        for name,info,other,section,value,size in struct.iter_unpack('<IBBHQQ',self.read(t[6],counts[0]*24,'DYNSYM')):
            self.symbols.append(dict(name=self.string(name),info=info,other=other,section=section,value=value,size=size))

    def relocation(self,target,info,addend,name):
        kind=info&0xffffffff
        symbol=info>>32
        if kind==0:return
        widths={257:8,258:4,259:2,260:8,261:4,262:2,1025:8,1026:8,1027:8,
                1028:8,1029:8,1030:8,1031:16,1032:8}
        width=widths.get(kind)
        if width is None:
            self.fail(f'unsupported dynamic relocation type {kind} in {name}')
        self.location(target,width,memory=True)
        if symbol>=len(self.symbols) and symbol:
            self.fail('relocation symbol index out of bounds')
        if any(p[1]&1 and p[3]<target+width and target<p[3]+p[6] for p in self.loads):
            self.blockers.append(f'{name} relocation writes executable memory at {target:#x}')
        pointer=None
        if kind in (257,1025,1026,1027,1032):
            if addend is None:
                try: addend=struct.unpack('<Q',self.read(target,8,'implicit relocation addend'))[0]
                except MetadataError:
                    # An implicit addend wholly in zero-fill memory is zero.
                    if any(p[3]+p[5]<=target and target+8<=p[3]+p[6] for p in self.loads):addend=0
                    else:raise
            if kind in (1027,1032):pointer=addend
            elif not symbol:pointer=addend
            elif self.symbols[symbol]['section']:
                pointer=self.symbols[symbol]['value']+addend
        if len(self.relocations)>=self.LIMIT:self.fail('relocation count exceeds limit')
        self.relocations.append(dict(target=target,width=width,type=kind,symbol=symbol,
                                     pointer=pointer,format=name))

    def read_relocations(self, table, width, name):
        if len(table)%width or len(table)//width>self.LIMIT:
            self.fail(f'invalid {name} table size')
        before=len(self.relocations)
        for values in struct.iter_unpack('<QQq' if width==24 else '<QQ',table):
            self.relocation(values[0],values[1],values[2] if width==24 else None,name)
        self.formats.append(dict(format=name,status='decoded',records=len(table)//width,
                                 writes=len(self.relocations)-before))

    def read_relr(self, table, name):
        if len(table)%8 or len(table)//8>self.LIMIT:self.fail('invalid RELR table size')
        where=None
        before=len(self.relocations)
        for (entry,) in struct.iter_unpack('<Q',table):
            if entry&1:
                if where is None:self.fail('RELR bitmap before base address')
                for bit in range(1,64):
                    if entry&(1<<bit):self.relocation(where+(bit-1)*8,1027,None,name)
                where+=63*8
                if where>=1<<64:self.fail('RELR cursor overflow')
            else:
                if entry%8:self.fail('unaligned RELR address')
                self.relocation(entry,1027,None,name)
                where=entry+8
        self.formats.append(dict(format=name,status='decoded',records=len(table)//8,
                                 writes=len(self.relocations)-before))

    def read_versions(self):
        t=self.tags
        values=()
        version_indices={0,1}
        if 0x6ffffff0 in t:
            if not self.symbols:self.fail('VERSYM without bounded DYNSYM')
            values=struct.unpack('<'+'H'*len(self.symbols),self.read(t[0x6ffffff0],2*len(self.symbols),'VERSYM'))
            self.versions['versym_count']=len(values)
        for address,count_tag,definition in ((0x6ffffffc,0x6ffffffd,True),(0x6ffffffe,0x6fffffff,False)):
            if address not in t and count_tag not in t:continue
            if address not in t or not 0<t.get(count_tag,0)<=65536:self.fail('invalid version chain count')
            cursor=t[address]
            for index in range(t[count_tag]):
                label='VERDEF' if definition else 'VERNEED'
                if definition:
                    version,flags,ndx,count,_,aux,next_=struct.unpack('<HHHHIII',self.read(cursor,20,label))
                    item=dict(index=ndx,flags=flags,names=[])
                    version_indices.add(ndx&0x7fff)
                else:
                    version,count,file,aux,next_=struct.unpack('<HHIII',self.read(cursor,16,label))
                    item=dict(file=self.string(file),names=[])
                if version!=1 or not count or not aux:self.fail('invalid version record')
                position=cursor+aux
                for j in range(count):
                    if definition:
                        name,step=struct.unpack('<II',self.read(position,8,label+' aux'))
                    else:
                        _,_,other,name,step=struct.unpack('<IHHII',self.read(position,16,label+' aux'))
                        version_indices.add(other&0x7fff)
                    item['names'].append(self.string(name))
                    if j+1<count:
                        if not step:self.fail('truncated version auxiliary chain')
                        position+=step
                    elif step:self.fail('version auxiliary count does not terminate chain')
                self.versions['definitions' if definition else 'requirements'].append(item)
                if index+1<t[count_tag]:
                    if not next_:self.fail('truncated version chain')
                    cursor+=next_
                elif next_:self.fail('version count does not terminate chain')
        if any(value&0x7fff not in version_indices for value in values):
            self.fail('VERSYM refers to an undeclared version index')

    def require_safe(self, regions):
        if self.blockers:self.fail('; '.join(dict.fromkeys(self.blockers)))
        for _,va,size,off in regions:
            if any(s['section'] and va<s['value']<va+size for s in self.symbols):
                self.fail('dynamic symbol exposes an indirect entry into selected function tail')
            for start,length,label in self.spans:
                if off<start+length and start<off+size:
                    self.fail('selected region overlaps '+label)
            for r in self.relocations:
                if va<r['target']+r['width'] and r['target']<va+size:
                    self.fail(f'{r["format"]} relocation overlaps selected code')
                if r['pointer'] is not None and va<r['pointer']<va+size:
                    self.fail('relocation creates an indirect entry into selected function tail')

    def verify_preserved(self, other):
        remaining=[p for p in other.phdrs if p[0]!=6]
        for original in (p for p in self.phdrs if p[0]!=6):
            if original not in remaining:self.fail('original segment layout changed')
            remaining.remove(original)
        if not remaining or any(p[0]!=1 or p[1]!=5 or p[2]<len(self.data) for p in remaining):
            self.fail('unexpected added segment; only appended RX file ranges are allowed')
        for offset,size,label in self.spans:
            if self.data[offset:offset+size]!=other.data[offset:offset+size]:
                self.fail('protected output changed '+label)
        if self.relocations!=other.relocations or self.entries!=other.entries:
            self.fail('protected output changed dynamic relocation semantics')

    def report(self):
        return dict(source='PT_DYNAMIC',section_table_required=False,
            dynamic_entries=len(self.entries),needed=getattr(self,'needed',[]),
            relocation_formats=self.formats,relocation_writes=len(self.relocations),
            dynamic_symbols=len(self.symbols),versions=self.versions,tls=self.tls,
            relro=[dict(va=p[3],size=p[6]) for p in self.phdrs if p[0]==0x6474e552],
            blockers=list(dict.fromkeys(self.blockers)),
            preserved_spans=[dict(offset=o,size=s,kind=k,sha256=hashlib.sha256(self.data[o:o+s]).hexdigest())
                             for o,s,k in self.spans])
