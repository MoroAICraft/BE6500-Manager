"""F2 crash rehearsal for persistent RU/EN file staging: synthetic data ONLY.

Always runs in an automatically deleted TemporaryDirectory on this PC.
It NEVER accepts router/owner file paths, does SSH/UCI, or installs boot hooks.
This lab verifies write-ahead recording, hash checks, explicit rollback refusal
on drift, and the fact that an uncertain crash is NOT an automatic retry.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import tempfile

KEYS=('ru','en','gjs','sysinfo','sysinfo_ap','index','apindex','wifi')
OWNER='BE6500_F2_SYNTHETIC_LAB_ONLY'
RAW={k:('SYNTHETIC_'+k+'\n').encode('ascii') for k in KEYS}
PROTOCOL='BE6500_RUEN_PERMANENT_JOURNAL_LAB_F2'

def sha(b):return hashlib.sha256(b).hexdigest()

def atomic(path:Path,data:bytes):
    if path.exists() or path.is_symlink():raise RuntimeError('overwrite forbidden')
    stage=path.with_name(path.name+'.pending')
    if stage.exists() or stage.is_symlink():raise RuntimeError('unexpected partial')
    with stage.open('xb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    os.replace(stage,path)
    if os.name!='nt':
        fd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)

class Lab:
    def __init__(self,root:Path):
        # root comes only from a TemporaryDirectory created by run().
        self.root=root
        if not root.is_dir() or root.is_symlink() or any(root.iterdir()):
            raise RuntimeError('nonempty / untrusted lab workspace')
        atomic(root/'owner',OWNER.encode('ascii'))
        self.payload=root/'payload';self.payload.mkdir(mode=0o700)
        self.wal=root/'wal';self.wal.mkdir(mode=0o700)
    def journal(self,phase):
        # Append-only separate numbered phase records. Never rewrite previous.
        if phase not in ('INTENT','COPIED','VERIFIED','MOUNT_READY','ROLLBACK_REQUESTED','ROLLED_BACK'):
            raise RuntimeError('unknown journal phase')
        n=len(list(self.wal.iterdir()))
        atomic(self.wal/(f'{n:02d}_'+phase+'.json'),json.dumps({'owner':OWNER,'phase':phase},sort_keys=True).encode())
    def inspect(self):
        if (self.root/'owner').read_bytes()!=OWNER.encode():return 'STOP_UNTRUSTED_OWNER'
        states=[]
        for k in KEYS:
            p=self.payload/(k+'.bin')
            if p.is_symlink():return 'STOP_UNTRUSTED_PAYLOAD'
            if p.exists():
                if not p.is_file() or sha(p.read_bytes())!=sha(RAW[k]):return 'STOP_UNTRUSTED_PAYLOAD'
                states.append(k)
        known={'owner','payload','wal'}
        if {p.name for p in self.root.iterdir()}!=known:return 'STOP_UNTRUSTED_WORKSPACE'
        if {p.name for p in self.payload.iterdir()}!={k+'.bin' for k in states}:
            return 'STOP_UNTRUSTED_PAYLOAD'
        if not states:return 'STAGED_EMPTY'
        if len(states)==len(KEYS):return 'ALL_EIGHT_SYNTHETIC_FILES_VERIFIED'
        return 'PARTIAL_STAGE_REQUIRES_MANUAL_DECISION'
    def stage(self,fail_after=None):
        # Never auto-resume after a failure; inspect and manually clean up.
        if self.inspect()!='STAGED_EMPTY':raise RuntimeError('automatic retry forbidden')
        self.journal('INTENT')
        for i,k in enumerate(KEYS,1):
            atomic(self.payload/(k+'.bin'),RAW[k])
            if fail_after==i:raise RuntimeError('simulated interrupted staging')
        self.journal('COPIED')
        if self.inspect()!='ALL_EIGHT_SYNTHETIC_FILES_VERIFIED':raise RuntimeError('verification failure')
        self.journal('VERIFIED')
        self.journal('MOUNT_READY')
    def rollback(self):
        result=self.inspect()
        if result not in ('STAGED_EMPTY','PARTIAL_STAGE_REQUIRES_MANUAL_DECISION','ALL_EIGHT_SYNTHETIC_FILES_VERIFIED'):
            raise RuntimeError('drift detected; refuse deletion')
        self.journal('ROLLBACK_REQUESTED')
        for k in reversed(KEYS):
            f=self.payload/(k+'.bin')
            if f.exists() and not f.is_symlink():
                if sha(f.read_bytes())!=sha(RAW[k]):raise RuntimeError('concurrent drift; refuse deletion')
                f.unlink()
        if self.inspect()!='STAGED_EMPTY':raise RuntimeError('rollback incomplete')
        self.journal('ROLLED_BACK')


def run() -> str:
    counts=0
    for i in range(len(KEYS)+1):
        with tempfile.TemporaryDirectory(prefix='be6500-f2-synthetic-') as d:
            lab=Lab(Path(d))
            try:lab.stage(fail_after=i if i>0 else None)
            except RuntimeError:
                if i==0:raise
            if i==0:
                if lab.inspect()!='ALL_EIGHT_SYNTHETIC_FILES_VERIFIED':raise RuntimeError('lab failed')
            elif lab.inspect()!='PARTIAL_STAGE_REQUIRES_MANUAL_DECISION' and i<len(KEYS):
                raise RuntimeError('unrecognized partial stage')
            lab.rollback()
            if lab.inspect()!='STAGED_EMPTY':raise RuntimeError('recovery failed')
            counts+=1
    return '\n'.join((f'protocol={PROTOCOL}', 'state=OFFLINE_SYNTHETIC_REHEARSAL_OK',
       'rehearsals='+str(counts),'real_router_files_used=NO',
       'real_boot_hook_installed=NO','router_write=NONE','persistent_write_authorized=NO',''))
