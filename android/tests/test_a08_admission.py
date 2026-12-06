import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from a08_acceptance import validate_report


class A08AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.identity=dict(sha256='test',files={})
        self.report=dict(schema=1,complete=True,pass_=True,source_identity=self.identity,
            source_unchanged=True,no_virtual_rtti=True,suite_count=25,
            runs=[dict(name=name,exit_code=0) for name in ('compatibility','codegen','entry','handler')])

    def test_complete_report(self):
        validate_report(self.report,self.identity)

    def test_build_only_report_is_refused(self):
        report=copy.deepcopy(self.report);report['runs']=[dict(name='build',exit_code=0)]
        with self.assertRaisesRegex(ValueError,'execution suites'):validate_report(report,self.identity)

    def test_missing_or_failed_execution_is_refused(self):
        for name in ('compatibility','codegen','entry','handler'):
            report=copy.deepcopy(self.report);next(r for r in report['runs'] if r['name']==name)['exit_code']=1
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'execution suites'):validate_report(report,self.identity)

    def test_stale_identity_is_refused(self):
        with self.assertRaisesRegex(ValueError,'source identity'):validate_report(self.report,dict(sha256='other',files={}))

    def test_incomplete_or_missing_architecture_check_is_refused(self):
        for key,value in [('complete',False),('pass_',False),('no_virtual_rtti',False),('suite_count',22),('source_unchanged',False)]:
            report=copy.deepcopy(self.report);report[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):validate_report(report,self.identity)


if __name__=='__main__':unittest.main()
