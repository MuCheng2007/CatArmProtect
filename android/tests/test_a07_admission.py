"""Adversarial evidence checks; these do not stand in for device execution."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a07_evidence import validate_android,validate_hardware,manifest,verify_manifest,source_identity


def document():
    flags=('binary_guard','dynamic_jni','runtime_jni','auto_pthread','auto_tls','auto_cpp_tls',
           'protected_jni','protected_canary','indexed_canary','protected_utf','protected_bytes')
    d=dict.fromkeys(flags,True)
    d.update(formal_profile_enabled=False,checkjni='1',abi='x86_64,arm64-v8a',bridge='libndk_translation.so',serial='emulator-test',page_size='4096',runs=[])
    for name in ('baseline','protected-0','protected-1','protected-2'):
        for i in range(2):d['runs'].append(dict(artifact=name,iteration=i,failures=0,cases=96,java_thread_checks=5120,
            worker_checks=8576,tls_callbacks=344,cpp_tls_destructors=32,byte_array_entry_calls=4096,
            byte_array_copy_observations=2048,byte_array_direct_observations=0,
            log='JAVA_THREADS threads=8 checks=5120 failures=0\nCATPROTECT_CALLS cases=96 failures=0'))
    return d


class AdmissionChecks(unittest.TestCase):
    def test_complete_android_shape(self):
        validate_android(document())

    def test_duplicate_runs_cannot_replace_missing_layout(self):
        d=document();d['runs'][-1]=copy.deepcopy(d['runs'][0])
        with self.assertRaisesRegex(ValueError,'matrix'):validate_android(d)

    def test_checkjni_is_required(self):
        d=document();d['checkjni']='0'
        with self.assertRaisesRegex(ValueError,'CheckJNI'):validate_android(d)

    def test_feature_or_destructor_coverage_cannot_be_omitted(self):
        for mutate in (lambda d:d.pop('protected_bytes'),lambda d:d['runs'][0].update(cpp_tls_destructors=0)):
            d=document();mutate(d)
            with self.assertRaises(ValueError):validate_android(d)

    def test_array_counters_must_match(self):
        d=document();d['runs'][0]['byte_array_direct_observations']=1
        with self.assertRaisesRegex(ValueError,'observations'):validate_android(d)

    def test_success_booleans_do_not_turn_emulator_into_hardware(self):
        pre=dict(eligible=True,native_arm64=True,emulator=False,page_size=4096,serial='emulator-test',
            properties={'ro.product.cpu.abi':'x86_64','ro.dalvik.vm.native.bridge':'libndk_translation.so','ro.kernel.qemu':'1'})
        with self.assertRaisesRegex(ValueError,'emulator/translation'):validate_hardware(pre,document(),source_identity())

    def test_forged_preflight_still_needs_matching_arm64_execution(self):
        pre=dict(eligible=True,native_arm64=True,emulator=False,page_size=4096,serial='emulator-test',
            properties={'ro.product.cpu.abi':'arm64-v8a','ro.dalvik.vm.native.bridge':'','sys.boot_completed':'1'})
        with self.assertRaisesRegex(ValueError,'execution uses translation'):validate_hardware(pre,document(),source_identity())

    def test_file_tamper_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'log').write_bytes(b'pass');m=manifest(root,['log']);verify_manifest(root,m)
            (root/'log').write_bytes(b'fail')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):verify_manifest(root,m)

    def test_manifest_cannot_escape_root(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'escapes root'):
                verify_manifest(Path(temp),dict(schema=1,files={'../outside':'0'*64}))


if __name__=='__main__':unittest.main()
