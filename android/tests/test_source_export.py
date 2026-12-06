"""Publication boundaries and portable environment defaults.

SPDX-License-Identifier: GPL-3.0-only
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
import open_source as source
import tool_paths

class SourceExportTests(unittest.TestCase):
    def test_jni_reference_provenance_and_slots(self):
        from jni_utf_fixture import reference_header,verify_header
        header=reference_header();slots=verify_header(header)
        self.assertEqual(len(slots),9);self.assertEqual(slots[228],'ExceptionCheck')
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);directory=root/'android/tests/vendor/android-jni'
            import shutil
            shutil.copytree(header.parent,directory)
            source.verify_jni(root)
            (directory/'jni.h').write_bytes(header.read_bytes()+b'\nchanged')
            with self.assertRaisesRegex(ValueError,'JNI reference header changed'):source.verify_jni(root)

    def test_scope_and_credential_audit(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);path=root/'notes.md'
            samples=[('private-key','-----BEGIN '+'PRIVATE KEY-----'),
                     ('github-token','gh'+'p_'+'x'*36),
                     ('aws-access-key','AK'+'IA'+'A'*16),
                     ('credential-url','http'+'s://'+'name:secret@example.invalid/'),
                     ('workstation-path','F:'+ '/AndroidSDK/private')]
            for kind,value in samples:
                path.write_text(value)
                with self.assertRaises(ValueError) as caught:source.scan(root)
                self.assertIn(kind,str(caught.exception));self.assertNotIn(value,str(caught.exception))
            path.write_text('public source')
            private=root/'renamed.p12';private.write_text('not even a real key')
            with self.assertRaisesRegex(ValueError,'excluded-file'):source.scan(root)
            private.unlink();(root/'research').mkdir();(root/'research/case.md').write_text('reference')
            with self.assertRaisesRegex(ValueError,'excluded-file'):source.scan(root)

    def test_artifacts_ignored_but_source_links_checked(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'build').mkdir();(root/'build/test-key.p12').write_text('local-only')
            path=root/'README.md';path.write_text('[missing](absent.md)')
            files=source.scan(root);self.assertEqual(files,[path])
            with self.assertRaisesRegex(ValueError,'documentation link'):source.links(root,files)
            path.write_text('[outside](../outside.md)')
            with self.assertRaisesRegex(ValueError,'escaping'):source.links(root,files)

    def test_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);target=root/'real.md';target.write_text('data')
            try:(root/'alias.md').symlink_to(target)
            except OSError:self.skipTest('host cannot create symlinks')
            with self.assertRaisesRegex(ValueError,'symlink'):source.scan(root)

    def test_candidate_manifest_tamper_and_deterministic_archive(self):
        # Use the actual source set/provenance to catch omissions across export,
        # inventory, archive and a second standalone re-export.
        with tempfile.TemporaryDirectory() as t:
            parent=Path(t);root=parent/'candidate';source.export(root,'2026-12-06')
            first=source.archive(root,parent/'one.zip');second=source.archive(root,parent/'two.zip')
            self.assertEqual(first['archive_sha256'],second['archive_sha256'])
            with zipfile.ZipFile(parent/'one.zip') as z:
                self.assertIn('LICENSE',z.namelist());self.assertIn('SBOM.spdx.json',z.namelist())
                self.assertTrue(all(item.create_system==3 for item in z.infolist()))
                self.assertFalse(any(n.startswith(('research/','analysis/','core/','build/')) for n in z.namelist()))
            with patch.object(source,'ROOT',root),patch.object(source,'ANDROID',root/'android'):
                source.export(parent/'reexport','2026-12-06')
            self.assertEqual((root/'SOURCE_MANIFEST.json').read_bytes(),(parent/'reexport/SOURCE_MANIFEST.json').read_bytes())
            with self.assertRaisesRegex(ValueError,'already exists'):source.export(root,'2026-12-06')
            readme=root/'README.md';original=readme.read_bytes();readme.write_bytes(original+b'\nchanged\n')
            with self.assertRaisesRegex(ValueError,'source file changed'):source.verify(root)
            readme.write_bytes(original);extra=root/'extra.md';extra.write_text('unregistered')
            with self.assertRaisesRegex(ValueError,'unregistered'):source.verify(root)

class ToolPathTests(unittest.TestCase):
    def test_explicit_environment_precedes_discovery(self):
        with patch.dict(os.environ,{'ANDROID_SDK_ROOT':'/sdk','ANDROID_HOME':'/fallback','JAVA_HOME':'/jdk','LLVM_BIN':'/llvm'},clear=True):
            self.assertEqual(tool_paths.sdk_default(),Path('/sdk'))
            self.assertEqual(tool_paths.java_home_default(),Path('/jdk'))
            self.assertEqual(tool_paths.llvm_default(),Path('/llvm'))
            self.assertEqual(tool_paths.adb_default().parent,Path('/sdk/platform-tools'))

    def test_missing_tools_and_android_home(self):
        with patch.dict(os.environ,{},clear=True),patch.object(tool_paths.shutil,'which',return_value=None):
            self.assertIsNone(tool_paths.sdk_default());self.assertIsNone(tool_paths.java_home_default());self.assertIsNone(tool_paths.llvm_default())
            self.assertEqual(tool_paths.adb_default().stem,'adb')
            os.environ['ANDROID_HOME']='/fallback';self.assertEqual(tool_paths.sdk_default(),Path('/fallback'))

if __name__=='__main__':unittest.main()
