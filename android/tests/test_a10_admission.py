import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from a10_acceptance import validate_report


class A10AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.identity=dict(sha256='test',files={})
        self.report=dict(schema=1,complete=True,pass_=True,source_identity=self.identity,source_unchanged=True,no_virtual_rtti=True,suite_count=29,
            runs=[dict(name=name,exit_code=0) for name in ('compatibility','codec','state')])

    def test_complete(self):validate_report(self.report,self.identity)

    def test_build_only_is_refused(self):
        report=dict(self.report,runs=[dict(name='build',exit_code=0)])
        with self.assertRaises(ValueError):validate_report(report,self.identity)

    def test_failed_target_execution_is_refused(self):
        for name in ('codec','state'):
            report=copy.deepcopy(self.report);next(r for r in report['runs'] if r['name']==name)['exit_code']=1
            with self.subTest(name=name),self.assertRaises(ValueError):validate_report(report,self.identity)

    def test_stale_incomplete_and_missing_architecture_are_refused(self):
        for key,value in [('complete',False),('source_identity',{}),('source_unchanged',False),('no_virtual_rtti',False),('suite_count',27)]:
            with self.subTest(key=key),self.assertRaises(ValueError):validate_report(dict(self.report,**{key:value}),self.identity)


if __name__=='__main__':unittest.main()
