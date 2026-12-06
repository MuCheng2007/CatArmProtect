import unittest
from android.jni_tables import jni_signature


class JniSignatureTests(unittest.TestCase):
    def test_integer_and_reference_arguments(self):
        s=jni_signature('(ZBCSIJLjava/lang/String;[[F[B)Ljava/lang/Object;')
        self.assertEqual(s.arguments,('pointer','pointer','u64','u64','u64','u64','u64','i64','pointer','pointer','pointer'))
        self.assertEqual(s.result,'pointer')

    def test_void_and_array_results(self):
        self.assertEqual(jni_signature('()V').result,'void')
        self.assertEqual(jni_signature('()[D').result,'pointer')
        self.assertEqual(len(jni_signature('('+'J'*14+')J').arguments),16)

    def test_unsupported_fp_and_oversized_signatures(self):
        for value in ('(F)J','()D','('+'J'*15+')J'):
            with self.subTest(value=value),self.assertRaises(ValueError):jni_signature(value)

    def test_invalid_grammar(self):
        for value in ('','J','(','(V)V','([V)V','()','()Vx','(L;)V','(Lfoo)V','(Lfoo.bar;)V','([)V','('+('['*256)+'I)V'):
            with self.subTest(value=value),self.assertRaises(ValueError):jni_signature(value)


if __name__=='__main__':unittest.main()
