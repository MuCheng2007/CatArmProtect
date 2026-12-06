import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from a09_acceptance import validate_report


class A09AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.identity=dict(sha256='test',files={})
        self.report=dict(schema=1,complete=True,pass_=True,source_identity=self.identity,source_unchanged=True,suite_count=27,
            runs=[dict(name=name,exit_code=0) for name in ('compatibility','dispatch','runtime')])

    def test_complete_report(self):validate_report(self.report,self.identity)

    def test_build_or_subset_is_refused(self):
        for runs in ([dict(name='build',exit_code=0)],self.report['runs'][:2]):
            report=dict(self.report,runs=runs)
            with self.assertRaises(ValueError):validate_report(report,self.identity)

    def test_stale_or_incomplete_is_refused(self):
        for key,value in [('source_identity',{}),('source_unchanged',False),('complete',False),('pass_',False),('suite_count',25)]:
            report=dict(self.report,**{key:value})
            with self.subTest(key=key),self.assertRaises(ValueError):validate_report(report,self.identity)

    def test_failed_actual_execution_is_refused(self):
        for name in ('compatibility','dispatch','runtime'):
            report=copy.deepcopy(self.report);next(r for r in report['runs'] if r['name']==name)['exit_code']=1
            with self.subTest(name=name),self.assertRaises(ValueError):validate_report(report,self.identity)


if __name__=='__main__':unittest.main()
