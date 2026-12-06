import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def fixture(extra=(), payloads=(), tls=False):
    """Sectionless valid geometry; RX code and RW metadata have separate LOADs."""
    data=bytearray(0x8000)
    tags=[(5,0x4800),(10,16),(6,0x4900),(11,24),(4,0x4a00),*extra,(0,0)]
    phdrs=[[1,5,0,0,0,0x4000,0x4000,16384],
           [1,6,0x4000,0x4000,0x4000,0x4000,0x5000,16384],
           [2,6,0x4100,0x4100,0x4100,len(tags)*16,len(tags)*16,8]]
    if tls:phdrs.append([7,4,0x6200,0x6200,0x6200,8,32,8])
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    cp.EH.pack_into(data,0,ident,3,183,1,0,64,0x7000,0,64,56,len(phdrs),64,1,0)
    for i,p in enumerate(phdrs):cp.PH.pack_into(data,64+i*56,*p)
    for i,pair in enumerate(tags):struct.pack_into('<qQ',data,0x4100+i*16,*pair)
    data[0x4800:0x4810]=b'\0LIBC\0libc.so\0\0\0'
    struct.pack_into('<III',data,0x4a00,1,1,0)
    struct.pack_into('<I',data,0x4a0c,0)
    struct.pack_into('<II',data,0x1000,0x91000400,0xd65f03c0)
    for off,payload in payloads:data[off:off+len(payload)]=payload
    return bytes(data)


class MetadataTests(unittest.TestCase):
    selection=[dict(va='0x1000',size='8')]

    def test_sectionless_and_tls(self):
        elf=cp.Elf(fixture(tls=True))
        self.assertEqual(elf.select(self.selection)[0][1],0x1000)
        report=elf.metadata.report()
        self.assertFalse(report['section_table_required'])
        self.assertEqual(report['tls'][0]['memory_size'],32)
        data=bytearray(fixture(tls=True))
        header=list(cp.EH.unpack_from(data));header[6]=header[11]=header[12]=header[13]=0
        cp.EH.pack_into(data,0,*header)
        elf=cp.Elf(data)
        self.assertEqual(elf.metadata.report()['tls'][0]['memory_size'],32)
        with self.assertRaisesRegex(cp.Rejected,'requires section headers'):elf.select(self.selection)

    def test_rela_and_rel(self):
        for tags,record in [([(7,0x4b00),(8,24),(9,24)],struct.pack('<QQq',0x6000,1027,0x1000)),
                            ([(17,0x4b00),(18,16),(19,16)],struct.pack('<QQ',0x6000,1027))]:
            elf=cp.Elf(fixture(tags,[(0x4b00,record),(0x6000,struct.pack('<Q',0x1000))]))
            elf.select(self.selection)
            self.assertEqual(elf.metadata.relocations[0]['pointer'],0x1000)

    def test_relr_bitmap_and_android_alias(self):
        for tags in ([(36,0x4b00),(35,16),(37,8)],
                     [(0x6fffe000,0x4b00),(0x6fffe001,16),(0x6fffe003,8)]):
            elf=cp.Elf(fixture(tags,[(0x4b00,struct.pack('<QQ',0x6000,11))]))
            self.assertEqual([r['target'] for r in elf.metadata.relocations],[0x6000,0x6008,0x6018])
            elf.select(self.selection)

    def test_reject_relr_bitmap_without_base(self):
        with self.assertRaisesRegex(cp.Rejected,'bitmap before'):
            cp.Elf(fixture([(36,0x4b00),(35,8),(37,8)],[(0x4b00,struct.pack('<Q',3))]))

    def test_aps2_recognized_and_refused(self):
        for address,size in ((0x6000000f,0x60000010),(0x60000011,0x60000012)):
            elf=cp.Elf(fixture([(address,0x4b00),(size,6)],[(0x4b00,b'APS2\0\0')]))
            self.assertEqual(elf.metadata.formats[0]['status'],'recognized_not_decoded')
            with self.assertRaisesRegex(cp.Rejected,'packed relocations'):
                elf.select(self.selection)

    def test_reject_text_write_and_textrel_flags(self):
        data=fixture([(7,0x4b00),(8,24),(9,24)],[(0x4b00,struct.pack('<QQq',0x1000,1027,0))])
        for blob in (data,fixture([(22,0)]),fixture([(30,4)])):
            with self.assertRaisesRegex(cp.Rejected,'text relocations|executable memory'):
                cp.Elf(blob).select(self.selection)

    def test_reject_relocation_indirect_tail_entry(self):
        for kind in (257,1027,1032):
            data=fixture([(7,0x4b00),(8,24),(9,24)],[(0x4b00,struct.pack('<QQq',0x6000,kind,0x1004))])
            with self.assertRaisesRegex(cp.Rejected,'indirect entry'):
                cp.Elf(data).select(self.selection)

    def test_reject_metadata_as_code(self):
        with self.assertRaisesRegex(cp.Rejected,'overlaps'):
            # Mark the metadata LOAD executable to exercise selection overlap.
            data=bytearray(fixture())
            p=list(cp.PH.unpack_from(data,120));p[1]=5;cp.PH.pack_into(data,120,*p)
            cp.Elf(data).select([dict(va='0x4900',size='24')])

    def test_reject_invalid_pairs_counts_and_ranges(self):
        for tags,payloads in [([(7,0x4b00)],[]), ([(7,0x4b00),(8,23),(9,24)],[]),
                              ([(7,0xfffffffffffffff0),(8,24),(9,24)],[]),
                              ([(7,0x4b00),(8,24),(9,24)],[(0x4b00,struct.pack('<QQq',0xfffffffffffffff8,1031,0))]),
                              ([(5,0x4800)],[]), ([(0x6ffffffe,0x4c00),(0x6fffffff,1)],[])]:
            with self.subTest(tags=tags),self.assertRaises(cp.Rejected):cp.Elf(fixture(tags,payloads))

    def test_preservation_detects_metadata_mutation(self):
        original=cp.Elf(fixture())
        changed=bytearray(fixture());changed[0x4801]=ord('X')
        other=cp.Elf(changed)
        # Simulate the sole permitted new LOAD in a writer result.
        other.metadata.phdrs=other.phdrs+[[1,5,0x8000,0xc000,0xc000,8,8,16384]]
        with self.assertRaisesRegex(ValueError,'changed DT_STRTAB'):
            original.metadata.verify_preserved(other.metadata)

    def test_near_placement_avoids_all_existing_loads(self):
        data=bytearray(fixture())
        header=list(cp.EH.unpack_from(data));header[10]=4;cp.EH.pack_into(data,0,*header)
        cp.PH.pack_into(data,64+3*56,1,4,0,0x20000000,0x20000000,0,4096,16384)
        elf=cp.Elf(data);occupied=[(p[3]&-cp.PAGE,cp.align(p[3]+p[6],cp.PAGE)) for p in elf.loads]
        before=occupied.copy();va=cp.allocate_near(0x1000,1<<20,occupied)
        self.assertEqual(va%cp.PAGE,0)
        self.assertTrue(-(1<<27)<=va-0x1000<(1<<27))
        self.assertTrue(all(va+(1<<20)<=a or b<=va for a,b in before))

    def test_version_chain_and_invalid_indices(self):
        tags=[(0x6ffffff0,0x4d00),(0x6ffffffe,0x4c00),(0x6fffffff,1)]
        record=struct.pack('<HHIII',1,1,6,16,0)+struct.pack('<IHHII',0,0,2,1,0)
        elf=cp.Elf(fixture(tags,[(0x4c00,record),(0x4d00,struct.pack('<H',2))]))
        self.assertEqual(elf.metadata.versions['requirements'][0]['names'],['LIBC'])
        with self.assertRaisesRegex(cp.Rejected,'undeclared version'):
            cp.Elf(fixture(tags,[(0x4c00,record),(0x4d00,struct.pack('<H',3))]))
        invalid=bytearray(record);struct.pack_into('<I',invalid,28,16)
        with self.assertRaisesRegex(cp.Rejected,'does not terminate'):
            cp.Elf(fixture(tags,[(0x4c00,invalid)]))

    def test_dynamic_alias_into_tail_refused(self):
        symbol=struct.pack('<IBBHQQ',1,2,0,1,0x1004,4)
        data=fixture(payloads=[(0x4918,symbol),(0x4a00,struct.pack('<IIIII',1,2,0,0,0))])
        with self.assertRaisesRegex(cp.Rejected,'dynamic symbol exposes'):
            cp.Elf(data).select(self.selection)

    def test_relative_prefix_counter_validated(self):
        tags=[(7,0x4b00),(8,24),(9,24),(0x6ffffff9,1)]
        with self.assertRaisesRegex(cp.Rejected,'non-relative'):
            cp.Elf(fixture(tags,[(0x4b00,struct.pack('<QQq',0x6000,257,0))]))
        with self.assertRaisesRegex(cp.Rejected,'without relocation table'):
            cp.Elf(fixture([(0x6ffffff9,1)]))


if __name__=='__main__':unittest.main()
