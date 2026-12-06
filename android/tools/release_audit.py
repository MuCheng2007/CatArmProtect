"""Closed release decisions tied to current source, immutable evidence and target scope."""
from pathlib import Path
import argparse,json,sys
from a06_regression import ROOT,source_identity
from a13_acceptance import verify

def decision(archive,current,profile,hardware=None,business=None):
    reasons=[]
    if archive.get('source_identity')!=current['sha256']:reasons.append('source-or-backend-changed-since-archive')
    if not archive.get('software_admission_pass'):reasons.append('software-admission-not-passed')
    allowed={'integer-leaf-v1','integer-call-lab-v1'}
    if profile not in allowed:reasons.append('profile-not-admitted')
    # Device records must come from the verified archive, never an arbitrary CLI assertion.
    pages=set()
    for record in hardware or []:
        if record.get('archive_bound') is True and record.get('real_arm64') is True and record.get('pass_') is True and record.get('page_size') in (4096,16384):pages.add(record['page_size'])
    for page in (4096,16384):
        if page not in pages:reasons.append('missing-real-arm64-'+str(page))
    if not business or business.get('archive_bound') is not True or business.get('pass_') is not True:reasons.append('missing-verified-business-apk')
    if profile.endswith('-lab-v1'):reasons.append('experimental-profile-not-public')
    return dict(schema=1,profile=profile,source_identity=current['sha256'],archive_source_identity=archive.get('source_identity'),historical_archive_valid=True,release_eligible=not reasons,formal_profile_enabled=not reasons,reasons=reasons)

def audit(path,profile):
    admission=verify(path)
    # A13 archive protocol has no physical-device/business binding. Do not elevate
    # it using loose JSON or an editable backlog status.
    return decision(admission,source_identity(),profile)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--archive',type=Path,required=True);p.add_argument('--profile',default='integer-leaf-v1');p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
    if out.exists():raise ValueError('audit output already exists')
    if out.is_relative_to(a.archive.resolve()):raise ValueError('frozen archive must remain read-only')
    result=audit(a.archive,a.profile);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2));return 0 if result['release_eligible'] else 2
if __name__=='__main__':raise SystemExit(main())
