import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import unittest
import warnings
import zipfile
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cp)


class PackagingTests(unittest.TestCase):
    def zip_check(self,names):
        stream=io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(stream,'w') as z:
                for name in names:z.writestr(name,b'test')
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:cp.check_zip(z)

    def test_normal_apk_names(self):
        self.zip_check(['AndroidManifest.xml','classes.dex','lib/arm64-v8a/libtest.so'])

    def test_reject_unsafe_zip_entries(self):
        for name in ('../outside','/absolute','C:/outside'):
            with self.subTest(name=name),self.assertRaises(cp.Rejected):
                self.zip_check(['AndroidManifest.xml',name])

    def test_reject_raw_backslash(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as z:
            z.writestr('AndroidManifest.xml',b'test')
            z.writestr('lib/test',b'test')
        raw=stream.getvalue().replace(b'lib/test',b'lib\\test')
        with zipfile.ZipFile(io.BytesIO(raw)) as z,self.assertRaises(cp.Rejected):cp.check_zip(z)

    def test_reject_duplicate_zip_entries(self):
        with self.assertRaises(cp.Rejected):self.zip_check(['AndroidManifest.xml','classes.dex','classes.dex'])

    def test_reject_missing_manifest(self):
        with self.assertRaises(cp.Rejected):self.zip_check(['classes.dex'])

    def test_transaction_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'app.apk';path.write_bytes(b'original')
            with self.assertRaises(cp.Rejected):cp.publish_pair(path,b'changed',{})
            self.assertEqual(path.read_bytes(),b'original')
            self.assertFalse(Path(str(path)+'.protection.json').exists())

    def test_transaction_preserves_existing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'app.apk';report=Path(str(path)+'.protection.json');report.write_bytes(b'keep')
            with self.assertRaises(cp.Rejected):cp.publish_pair(path,b'changed',{})
            self.assertFalse(path.exists());self.assertEqual(report.read_bytes(),b'keep')

    def test_elf_input_refusals(self):
        for data in (b'',b'\x7fELF',b'X'*64):
            with self.assertRaises(cp.Rejected):cp.Elf(data)

    def test_real_layout_rejects_4k(self):
        source=ROOT/'build/android-demo-v1/libcatprotectdemo.so'
        self.assertTrue(source.exists(),'build the demo fixture first')
        data=bytearray(source.read_bytes());h=cp.EH.unpack_from(data)
        for i in range(h[10]):
            off=h[5]+i*cp.PH.size
            ph=list(cp.PH.unpack_from(data,off))
            if ph[0]==1:
                ph[7]=4096;cp.PH.pack_into(data,off,*ph);break
        with self.assertRaises(cp.Rejected):cp.Elf(data)

    def test_reject_overlapping_and_ambiguous_selections(self):
        image=cp.Elf((ROOT/'build/android-demo-v1/libcatprotectdemo.so').read_bytes())
        for selection in ([{'symbol':'cp_mix'},{'symbol':'cp_mix'}],
                          [{'symbol':'not_a_function'}],[],
                          [{'symbol':'cp_mix','va':'0x123'}],{}):
            with self.subTest(selection=selection),self.assertRaises(cp.Rejected):image.select(selection)

    def test_reject_external_entry_into_erased_tail(self):
        data=bytearray((ROOT/'build/android-demo-v1/libcatprotectdemo.so').read_bytes())
        image=cp.Elf(data);target,size=image.symbol('cp_mix');source,_=image.symbol('cp_unsupported')
        off=image.offset(source,4)
        struct.pack_into('<I',data,off,0x14000000|((((target+4)-source)//4)&0x3ffffff))
        with self.assertRaisesRegex(cp.Rejected,'external direct branch'):
            cp.Elf(data).select([{'symbol':'cp_mix'}])

    def test_reject_bti_and_pac_entries(self):
        source=(ROOT/'build/android-demo-v1/libcatprotectdemo.so').read_bytes()
        image=cp.Elf(source);va,size=image.symbol('cp_mix');offset=image.offset(va,size)
        for word in (0xd503245f,0xd503233f):
            data=bytearray(source);struct.pack_into('<I',data,offset,word)
            with self.subTest(word=word),self.assertRaisesRegex(cp.Rejected,'BTI/PAC'):
                cp.Elf(data).select([{'symbol':'cp_mix'}])

    def test_rx_allocated_data_is_not_a_direct_branch(self):
        image=object.__new__(cp.Elf);image.hardened=False
        # An ELF string/data word in RX happens to encode B into the code tail.
        image.data=struct.pack('<III',0xd2800020,0xd65f03c0,0x17ffffff)
        image.loads=[(1,5,0,0x1000,0x1000,12,12,16384)]
        image.sections=[(0,1,6,0x1000,0,8,0,0,4,0),(0,1,2,0x1008,8,4,0,0,4,0)]
        image.metadata=SimpleNamespace(require_safe=lambda _:None)
        self.assertEqual(image.select([dict(va='0x1000',size='8')])[0][1],0x1000)
        image.sections[1]=(0,1,6,0x1008,8,4,0,0,4,0)
        with self.assertRaisesRegex(cp.Rejected,'external direct branch'):
            image.select([dict(va='0x1000',size='8')])


if __name__=='__main__':unittest.main()
