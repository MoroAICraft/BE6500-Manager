"""Clean release packaging only. No router, credential store or private project I/O.

Use a fresh PyInstaller output tree. Explicitly copy only checked candidate files
and verify the entire ZIP against the selected tree. This does NOT certify the
application's source as owner-independent or prove absence of arbitrary embedded
secrets in dependencies. Public release requires a separate source review.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

APP = 'BE6500_RN02_1.0.64_Manager'
GUIDES = ('README_RU.txt', 'README_EN.txt')
ROOT_FILES = {APP+'.exe', *GUIDES, 'START_BE6500.cmd', 'READ_ME_FIRST.txt'}
FORBIDDEN_NAMES = {'localization_payload','ru_en_v11_offline_candidate_not_installer.zip','hostkeys.json','known_hosts','temporary_login.dpapi', 'ruen_project_path.json',
                   'language.json','id_rsa','id_ed25519','credentials.json','secrets.json',
                   'be6500_9x_a_state.json', 'be6500-manager','be6500_root_ssh',
                   'backups','backup','logs','__pycache__','.git','be6500_rn02_ruen_project.zip'}
FORBIDDEN_SUFFIXES = ('.dpapi','.key','.ppk','.pfx','.p12','.log','.bak','.old','.img','.trd','.dmp')

class GateError(Exception): pass

def _plain(p, directory=False):
    s=p.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400):
        raise GateError('link or reparse point rejected')
    if not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)):
        raise GateError('unexpected filesystem object')

def _sha(f):
    h=hashlib.sha256()
    for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def _hash(p):
    _plain(p)
    with p.open('rb') as f: return _sha(f)

def _name_guard(parts):
    if any(n.casefold() in FORBIDDEN_NAMES or n.casefold().endswith(FORBIDDEN_SUFFIXES)
           or n.startswith('.login-') or n.startswith('.project-')
           or ':' in n or '\\' in n or n.endswith((' ','.')) for n in parts):
        raise GateError('personal-state or ambiguous filename rejected')

def snapshot(root):
    root=Path(root); _plain(root,True)
    if {p.name for p in root.iterdir()} != ROOT_FILES|{'_internal'}:
        raise GateError('unexpected top-level release content')
    result={}; folded=set()
    def walk(folder):
        _plain(folder,True)
        for p in sorted(folder.iterdir()):
            rel=p.relative_to(root); _name_guard(rel.parts)
            key=rel.as_posix(); normalized=key.casefold()
            if normalized in folded: raise GateError('case collision')
            folded.add(normalized)
            if p.is_dir(): walk(p)
            else: result[key]=_hash(p)
    walk(root)
    if not ROOT_FILES.issubset(result): raise GateError('root files incomplete')
    if not any(k.startswith('_internal/') for k in result): raise GateError('runtime missing')
    return result


def verify_zip(path, expected):
    with zipfile.ZipFile(path,'r') as z:
        names=[i.filename for i in z.infolist()]
        targets={APP+'/'+name:sha for name,sha in expected.items()}
        if len(names)!=len(targets) or set(names)!=set(targets): raise GateError('ZIP member mismatch')
        for i in z.infolist():
            if i.is_dir() or i.flag_bits&1 or stat.S_ISLNK(i.external_attr>>16): raise GateError('unexpected ZIP entry type')
            with z.open(i) as f:
                if _sha(f)!=targets[i.filename]: raise GateError('ZIP digest mismatch')


def package(root,destination):
    root=Path(root); destination=Path(destination)
    if destination.exists() or destination.is_symlink(): raise GateError('ZIP destination must be new')
    if root.resolve() in destination.resolve().parents: raise GateError('ZIP within release tree')
    expected=snapshot(root)
    # Write a temporary archive outside the source tree, and only publish after
    # comparing every member byte-for-byte with the verified snapshot.
    with tempfile.TemporaryDirectory(dir=destination.parent,prefix='.release-') as d:
        temp=Path(d)/'checked.zip'
        with zipfile.ZipFile(temp,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for name in expected: z.write(root/name,APP+'/'+name)
        verify_zip(temp,expected)
        if snapshot(root)!=expected: raise GateError('release tree changed during packaging')
        # Exclusive create: never overwrite a previously existing owner ZIP.
        created=False
        try:
            with destination.open('xb') as out:
                created=True
                with temp.open('rb') as inp:
                    for block in iter(lambda:inp.read(1024*1024),b''):out.write(block)
                out.flush();os.fsync(out.fileno())
            verify_zip(destination,expected)
        except BaseException:
            if created: destination.unlink(missing_ok=True)
            raise
    return len(expected)


def main():
    try:
        if len(sys.argv)!=4: raise GateError('invalid arguments')
        if sys.argv[1]=='package': print('CLEAN_ZIP_VERIFIED files='+str(package(sys.argv[2],sys.argv[3])))
        else: raise GateError('unknown operation')
        return 0
    except (GateError,OSError,ValueError,zipfile.BadZipFile,RuntimeError):
        # Do not print a filename/path; it could contain personal information.
        print('RELEASE_GATE_FAILED: archive not approved',file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
