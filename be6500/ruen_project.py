"""Private local project container. No router calls, no credentials in manifest.
Original inner ZIPs are pinned and retained byte-for-byte; no extractall.
"""
from contextlib import contextmanager
import hashlib, io, json, os, tempfile, zipfile
from pathlib import Path
from .core import SafetyError
from .localization import _preferences
from .router_xmir_live_reference import PINNED_9L
from .ruen_live_rebase import RECEIPT_BACKUP_SHA256
from .ruen_trial_9ac import RECEIPT_REBASE_SHA256
from .ruen_screen_rebase_9ae import EXPECTED_9AD_SHA
from .ruen_v7_trial_9af import EXPECTED

PINS = dict(zip(('9L','9AA','9AB','9AD','9AE'), (PINNED_9L, RECEIPT_BACKUP_SHA256, RECEIPT_REBASE_SHA256, EXPECTED_9AD_SHA, EXPECTED)))
MAX = 2_000_000
MANIFEST = {'protocol':'BE6500_RUEN_PROJECT_1','model':'RN02','firmware':'1.0.64','sha256':PINS}

def _bounded(path,limit):
    p=Path(path)
    if p.is_symlink() or not p.is_file():raise SafetyError('RU/EN: ожидается обычный ZIP-файл.')
    with p.open('rb') as f:b=f.read(limit+1)
    if len(b)>limit:raise SafetyError('RU/EN: превышен допустимый размер ZIP.')
    return b

def _check(key,b):
    if len(b)>MAX or hashlib.sha256(b).hexdigest()!=PINS[key]:
        raise SafetyError('RU/EN: контрольная сумма '+key+' не совпадает. Выберите исходный ZIP.')
    return b

def read_project(path):
    try:
        b=_bounded(path,5*MAX+50000)
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            infos=z.infolist(); names=[x.filename for x in infos]
            if len(names)!=6 or set(names)!={'manifest.json'}|{k+'.zip' for k in PINS}:
                raise ValueError('members')
            for i in infos:
                if i.is_dir() or i.flag_bits&1 or i.file_size>(4096 if i.filename=='manifest.json' else MAX):raise ValueError('size')
            if json.loads(z.read('manifest.json'))!=MANIFEST:raise ValueError('manifest')
            return {k:_check(k,z.read(k+'.zip')) for k in PINS}
    except SafetyError:raise
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,NotImplementedError):
        raise SafetyError('RU/EN: единый архив повреждён или не соответствует проекту RN02/1.0.64.') from None

def create_project(paths,destination):
    if len(paths)!=5:raise SafetyError('RU/EN: нужны пять исходных архивов.')
    try: files={k:_check(k,_bounded(p,MAX)) for k,p in zip(PINS,paths)}
    except OSError:raise SafetyError('RU/EN: не удалось прочитать исходный ZIP.') from None
    buffer=io.BytesIO()
    with zipfile.ZipFile(buffer,'w',zipfile.ZIP_STORED) as z:
        z.writestr('manifest.json',json.dumps(MANIFEST,sort_keys=True))
        for k,b in files.items():z.writestr(k+'.zip',b)
    p=Path(destination); created=False
    try:
        with p.open('xb') as f:
            created=True;f.write(buffer.getvalue());f.flush();os.fsync(f.fileno())
        if read_project(p)!=files:raise ValueError('verification')
    except Exception:
        if created:p.unlink(missing_ok=True)
        raise SafetyError('RU/EN: архив не сохранён. Выберите новое имя, существующие файлы не заменяются.') from None
    return p

@contextmanager
def project_paths(path,keys):
    data=read_project(path)
    if any(k not in PINS for k in keys):raise SafetyError('RU/EN: неверный состав операции.')
    with tempfile.TemporaryDirectory(prefix='be6500-private-') as d:
        out=[]
        for k in keys:
            p=Path(d)/(k+'.zip');fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as f:f.write(data[k])
            out.append(p)
        yield out

def load_project_path():
    try:
        p=(_preferences().parent/'ruen_project_path.json');v=json.loads(p.read_text(encoding='utf-8'))
        s=v['path'];return s if isinstance(s,str) and Path(s).is_file() else ''
    except (OSError,ValueError,KeyError,TypeError):return ''

def save_project_path(path):
    p=_preferences().parent/'ruen_project_path.json'
    try:
        p.parent.mkdir(parents=True,exist_ok=True)
        if not path:p.unlink(missing_ok=True);return True
        fd,t=tempfile.mkstemp(dir=p.parent,prefix='.project-')
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump({'path':str(Path(path).resolve())},f)
            os.replace(t,p)
        finally:Path(t).unlink(missing_ok=True)
        return True
    except OSError:return False
