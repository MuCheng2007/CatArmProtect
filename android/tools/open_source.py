#!/usr/bin/env python3
"""Prepare and verify a source-only standalone publication candidate.

SPDX-License-Identifier: GPL-3.0-only
"""
import argparse
import datetime
import difflib
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[2]
ANDROID=ROOT/'android'
META={'UPSTREAM.json','PATCHES.json','upstream.patch','CHANGES.md'}
PRIVATE={'.p12','.pfx','.jks','.keystore','.pem','.key','.apk','.so','.a','.o','.obj','.exe','.dll','.pdb','.zip','.i64','.idb','.bin'}
TEXT={'.py','.cpp','.hpp','.c','.h','.S','.inc','.sh','.ps1','.md','.json','.xml','.java'}
SPECIAL={'LICENSE','NOTICE','VERSION','.gitattributes'}
SCANS={
    'private-key':re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
    'github-token':re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b'),
    'aws-access-key':re.compile(r'\bAKIA[A-Z0-9]{16}\b'),
    'credential-url':re.compile(r'https?://[^\s/@:]+:[^\s/@]+@'),
    'workstation-path':re.compile(r'(?i)(?:\b[A-Z]:[\\/](?:Users|Downloads|AndroidSDK|Android[\\/]|Program Files|VMProtect Professional)|/mnt/[a-z]/|C:[\\/]Users[\\/]mutual)'),
}

def require(ok,message):
    if not ok:raise ValueError(message)

def sha(data):return hashlib.sha256(data).hexdigest()
def normalized(data):return data.decode('utf-8-sig').replace('\r\n','\n').replace('\r','\n').encode()
def write_json(path,value):path.write_text(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n',encoding='utf-8',newline='\n')
def read_json(path):return json.loads(path.read_text(encoding='utf-8'))
def retained(name):return name.startswith(('include/','src/','runtime/')) or name in {'LICENSE','NOTICE','VERSION','docs/research.md','docs/zh-CN/research.md'}

def vendor(upstream,date):
    directory=ANDROID/'vendor/myvmp';info=read_json(directory/'UPSTREAM.json');commit=info['commit']
    require(re.fullmatch(r'[0-9a-f]{40}',commit),'invalid pinned upstream commit')
    revision=subprocess.run(['git','-C',str(upstream),'rev-parse',commit+'^{commit}'],capture_output=True,text=True,check=True).stdout.strip()
    require(revision==commit,'upstream revision mismatch')
    archive=subprocess.run(['git','-C',str(upstream),'archive','--format=tar',commit],capture_output=True,check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        originals={m.name:tar.extractfile(m).read() for m in tar.getmembers() if m.isfile() and retained(m.name)}
    for name in ('LICENSE','NOTICE'):
        require(normalized((directory/name).read_bytes())==normalized(originals[name]),'upstream legal notice changed: '+name)
    for name in ('docs/research.md','docs/zh-CN/research.md'):
        target=directory/name;target.parent.mkdir(parents=True,exist_ok=True)
        text=normalized(originals[name]).decode()
        # Preserve the bibliography without importing the upstream documentation
        # tree. Links to omitted guides resolve to the pinned public revision.
        def bibliography_link(match):
            link=match[1]
            if re.match(r'\w+://|mailto:|#',link) or link.endswith('research.md'):return match[0]
            return ']('+info['url']+'/blob/'+commit+'/'+(PurePosixPath(name).parent/link).as_posix()+')'
        text=re.sub(r'\]\(([^)]+)\)',bibliography_link,text)
        text='<!-- Modified '+date+': omitted upstream guide links point to the pinned revision. -->\n'+text
        target.write_text(text,encoding='utf-8',newline='\n')
    local={p.relative_to(directory).as_posix():p.read_bytes() for p in directory.rglob('*') if p.is_file() and p.name not in META}
    rows=[];patch=[]
    for name in sorted(set(local)|set(originals)):
        before=normalized(originals[name]) if name in originals else b''
        after=normalized(local[name]) if name in local else b''
        status='unchanged' if name in originals and name in local and before==after else 'added' if name not in originals else 'omitted' if name not in local else 'modified'
        rows.append(dict(path=name,status=status,upstream_sha256=sha(before) if name in originals else None,local_sha256=sha(after) if name in local else None))
        if before!=after:
            patch.extend(difflib.unified_diff(before.decode().splitlines(True),after.decode().splitlines(True),
                fromfile='a/android/vendor/myvmp/'+name if name in originals else '/dev/null',
                tofile='b/android/vendor/myvmp/'+name if name in local else '/dev/null'))
    (directory/'upstream.patch').write_text(''.join(patch),encoding='utf-8',newline='\n')
    changes=dict(schema=1,upstream=info['url'],commit=commit,modified_date=date,hash_normalization='UTF-8 without BOM; LF',files=rows)
    write_json(directory/'PATCHES.json',changes)
    counts={s:sum(r['status']==s for r in rows) for s in ('unchanged','modified','added','omitted')}
    (directory/'CHANGES.md').write_text(f'''# Android fork modifications

Modified {date}, relative to upstream `{commit}`. The original GPL/NOTICE remain unchanged.

The fork adds Android ABI/guard integration, typed native emission, field/state codecs, dispatch variants, source/exception CFG mapping and a VM exception-resume entry. Its canonical AArch64 assembly is paired with regenerated blobs/layouts. Other upstream architectures are retained as dependency source, not advertised Android CLI targets.

`PATCHES.json` lists every retained/omitted path and normalized content hash. `upstream.patch` contains the textual delta with repository-relative paths. Counts: {json.dumps(counts,sort_keys=True)}.
''',encoding='utf-8',newline='\n')
    info.update(scope='include, src, runtime; original legal notices/version and research bibliography',license='GPL-3.0-only',modified_date=date,
        modifications='CHANGES.md',modifications_manifest='PATCHES.json',modifications_manifest_sha256=sha((directory/'PATCHES.json').read_bytes()),
        patch='upstream.patch',patch_sha256=sha((directory/'upstream.patch').read_bytes()),upstream_license_sha256=sha(normalized(originals['LICENSE'])),upstream_notice_sha256=sha(normalized(originals['NOTICE'])))
    write_json(directory/'UPSTREAM.json',info);return counts

def verify_vendor(root):
    directory=root/'android/vendor/myvmp';info=read_json(directory/'UPSTREAM.json');record=read_json(directory/'PATCHES.json')
    require(record['commit']==info['commit'],'vendor commit binding changed')
    require(sha((directory/'PATCHES.json').read_bytes())==info['modifications_manifest_sha256'],'vendor inventory changed')
    require(sha((directory/'upstream.patch').read_bytes())==info['patch_sha256'],'vendor patch changed')
    expected={r['path']:r['local_sha256'] for r in record['files'] if r['local_sha256'] is not None}
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p.name not in META}
    require(actual==set(expected),'vendor retained file set changed')
    for name,value in expected.items():require(sha(normalized((directory/name).read_bytes()))==value,'vendor file changed: '+name)
    for name in ('LICENSE','NOTICE'):require(sha(normalized((directory/name).read_bytes()))==info['upstream_'+name.lower()+'_sha256'],'upstream notice changed')

def verify_jni(root):
    directory=root/'android/tests/vendor/android-jni';info=read_json(directory/'UPSTREAM.json')
    require(info['license']=='Apache-2.0' and info['modified'] is False,'JNI header provenance changed')
    require(sha((directory/'jni.h').read_bytes())==info['sha256'],'JNI reference header changed')
    require('Apache License' in (directory/'LICENSE').read_text(),'JNI license missing')

def source_items():
    # A prepared standalone tree retains its inventory, rather than the parent
    # project's template directory. It can be re-exported without that parent.
    if not (ANDROID/'public').is_dir() and (ROOT/'SOURCE_MANIFEST.json').is_file():
        verify(ROOT)
        return [(name,ROOT/name) for name in sorted(read_json(ROOT/'SOURCE_MANIFEST.json')['files']) if name!='SBOM.spdx.json']
    items=[]
    for path in sorted(ANDROID.rglob('*')):
        relative=path.relative_to(ANDROID)
        if '__pycache__' in relative.parts or path.suffix in ('.pyc','.pyo') or relative.parts[0]=='public':continue
        require(not path.is_symlink(),'symlink in source: '+relative.as_posix())
        if not path.is_file():continue
        require(path.suffix in TEXT or path.name in SPECIAL or path.name=='upstream.patch','unexpected source file: '+relative.as_posix())
        items.append(('android/'+relative.as_posix(),path))
    for path in sorted((ANDROID/'public').rglob('*')):
        require(not path.is_symlink(),'symlink in public template')
        if path.is_file():items.append((path.relative_to(ANDROID/'public').as_posix(),path))
    items.append(('LICENSE',ANDROID/'LICENSE'))
    require(len(items)==len({n for n,_ in items}),'duplicate exported name')
    return items

def ignored(relative):
    return relative.parts[0] in {'.git','build','dist','.venv'} or '__pycache__' in relative.parts or relative.suffix in {'.pyc','.pyo'}

def scan(root):
    findings=[];files=[]
    for path in sorted(root.rglob('*')):
        relative=path.relative_to(root)
        if ignored(relative):continue
        require(not path.is_symlink(),'symlink in candidate: '+relative.as_posix())
        if not path.is_file():continue
        name=relative.as_posix();files.append(path)
        if relative.parts[0] in {'research','analysis','core','app','sdk'} or path.suffix.lower() in PRIVATE or path.name=='.env':findings.append(dict(path=name,kind='excluded-file'))
        for line,text in enumerate(path.read_text(encoding='utf-8-sig').splitlines(),1):
            for kind,pattern in SCANS.items():
                if pattern.search(text):findings.append(dict(path=name,line=line,kind=kind))
    require(not findings,'source audit failed (values redacted): '+json.dumps(findings,ensure_ascii=False))
    return files

def links(root,files):
    for path in files:
        if path.suffix!='.md':continue
        text=path.read_text()
        for target in re.findall(r'(?<!!)\[[^\]]+\]\(([^)]+)\)',text):
            target=target.strip('<>').split('#',1)[0]
            if not target or re.match(r'\w+://|mailto:',target):continue
            resolved=(path.parent/target).resolve()
            require(resolved.is_relative_to(root.resolve()) and resolved.exists(),'broken/escaping documentation link: '+path.relative_to(root).as_posix()+' -> '+target)

def sbom(root,date,files):
    records=[]
    for path in files:
        name=path.relative_to(root).as_posix();data=path.read_bytes()
        records.append(dict(SPDXID='SPDXRef-File-'+sha(name.encode())[:20],fileName='./'+name,
            checksums=[dict(algorithm='SHA256',checksumValue=sha(data)),dict(algorithm='SHA1',checksumValue=hashlib.sha1(data).hexdigest())],
            licenseConcluded='NOASSERTION',licenseInfoInFiles=['NOASSERTION'],copyrightText='NOASSERTION'))
    tree=sha(''.join(r['checksums'][0]['checksumValue'] for r in records).encode());upstream=read_json(root/'android/vendor/myvmp/UPSTREAM.json');jni=read_json(root/'android/tests/vendor/android-jni/UPSTREAM.json')
    package=dict(name='CatArmProtect (CAP)',SPDXID='SPDXRef-Package',versionInfo=(root/'VERSION').read_text().strip(),downloadLocation='NOASSERTION',filesAnalyzed=True,
        packageVerificationCode=dict(packageVerificationCodeValue=hashlib.sha1(''.join(sorted(r['checksums'][1]['checksumValue'] for r in records)).encode()).hexdigest()),
        licenseConcluded='GPL-3.0-only',licenseDeclared='GPL-3.0-only',copyrightText='NOASSERTION')
    return dict(spdxVersion='SPDX-2.3',dataLicense='CC0-1.0',SPDXID='SPDXRef-DOCUMENT',name='CatArmProtect (CAP) source preview',
        documentNamespace='https://spdx.org/spdxdocs/catarmprotect-'+tree,
        creationInfo=dict(creators=['Tool: CAP-source-exporter'],created=date+'T00:00:00Z'),packages=[package,
        dict(name='myVMP',SPDXID='SPDXRef-myVMP',versionInfo=upstream['commit'],downloadLocation='git+'+upstream['url']+'@'+upstream['commit'],filesAnalyzed=False,licenseConcluded='GPL-3.0-only',licenseDeclared='GPL-3.0-only',copyrightText='See retained NOTICE'),
        dict(name='AOSP JNI test header',SPDXID='SPDXRef-AndroidJNI',versionInfo=jni['commit'],downloadLocation='git+'+jni['url']+'@'+jni['commit'],filesAnalyzed=False,licenseConcluded='Apache-2.0',licenseDeclared='Apache-2.0',copyrightText='Copyright (C) 2006 The Android Open Source Project')],files=records,
        relationships=[dict(spdxElementId='SPDXRef-DOCUMENT',relationshipType='DESCRIBES',relatedSpdxElement='SPDXRef-Package'),
            dict(spdxElementId='SPDXRef-Package',relationshipType='DEPENDS_ON',relatedSpdxElement='SPDXRef-myVMP'),
            dict(spdxElementId='SPDXRef-AndroidJNI',relationshipType='TEST_DEPENDENCY_OF',relatedSpdxElement='SPDXRef-Package')]+[
            dict(spdxElementId='SPDXRef-Package',relationshipType='CONTAINS',relatedSpdxElement=r['SPDXID']) for r in records])

def verify(root):
    root=root.resolve();files=scan(root);links(root,files);verify_vendor(root);verify_jni(root)
    record=read_json(root/'SOURCE_MANIFEST.json');expected=record['files']
    actual={p.relative_to(root).as_posix() for p in files}-{'SOURCE_MANIFEST.json'}
    require(actual==set(expected),'unregistered/missing source file')
    for name,item in expected.items():require(sha((root/name).read_bytes())==item['sha256'],'source file changed: '+name)
    inventory=read_json(root/'SBOM.spdx.json')
    for row in inventory['files']:
        require(sha((root/row['fileName'][2:]).read_bytes())==row['checksums'][0]['checksumValue'],'SBOM file changed')
    return dict(schema=1,pass_=True,source_files=len(expected),source_manifest_sha256=sha((root/'SOURCE_MANIFEST.json').read_bytes()),license='GPL-3.0-only',public_preview=True,hardware_verified=False)

def export(output,date):
    output=output.resolve();require(not output.exists(),'output already exists')
    require(not output.is_relative_to(ANDROID.resolve()),'output must be outside Android source')
    verify_vendor(ROOT);output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent,prefix='.source-export-') as temporary:
        temporary=Path(temporary).resolve();require(temporary.is_relative_to(output.parent),'temporary directory escaped output parent');stage=temporary/'source';stage.mkdir()
        for name,path in source_items():
            target=stage/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(normalized(path.read_bytes()))
            if target.suffix=='.sh':target.chmod(0o755)
        files=scan(stage);links(stage,files)
        write_json(stage/'SBOM.spdx.json',sbom(stage,date,files))
        write_json(stage/'SOURCE_MANIFEST.json',dict(schema=1,date=date,scope='standalone Android ARM64 source preview',license='GPL-3.0-only',files={
            p.relative_to(stage).as_posix():dict(sha256=sha(p.read_bytes()),bytes=p.stat().st_size,mode='0755' if p.suffix=='.sh' else '0644') for p in scan(stage)}))
        proof=verify(stage)
        require(stage.resolve().is_relative_to(temporary) and not output.exists(),'unsafe export move')
        stage.rename(output)
    return proof

def archive(root,output):
    proof=verify(root);require(not output.exists(),'archive already exists');output.parent.mkdir(parents=True,exist_ok=True)
    names=sorted([*read_json(root/'SOURCE_MANIFEST.json')['files'],'SOURCE_MANIFEST.json'])
    with output.open('xb') as stream,zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name in names:
            info=zipfile.ZipInfo(name,(2000,1,1,0,0,0));info.create_system=3;info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=(0o100755 if name.endswith('.sh') else 0o100644)<<16;z.writestr(info,(root/name).read_bytes())
    return dict(**proof,archive_sha256=sha(output.read_bytes()),archive_bytes=output.stat().st_size)

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    q=s.add_parser('vendor');q.add_argument('--upstream',type=Path,required=True);q.add_argument('--date',default=datetime.date.today().isoformat())
    q=s.add_parser('export');q.add_argument('--output',type=Path,required=True);q.add_argument('--date',default=datetime.date.today().isoformat())
    q=s.add_parser('verify');q.add_argument('root',type=Path)
    q=s.add_parser('archive');q.add_argument('root',type=Path);q.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.command=='vendor':result=vendor(a.upstream,a.date)
    elif a.command=='export':result=export(a.output,a.date)
    elif a.command=='verify':result=verify(a.root)
    else:result=archive(a.root,a.output)
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
