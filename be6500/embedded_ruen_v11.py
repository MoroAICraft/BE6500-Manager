"""Exact, privacy-reduced built-in v11 data and conservative F19 installation.

Only the nine final overlay payloads and a sanitized F19 startup are shipped.
No private source project/backup/config or routers are accessed at import time.
A mismatch of any target template or local payload stops BEFORE persistent writes.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass

from .core import SafetyError
from . import ruen_v11_persistent_f18 as f18
from . import ruen_v11_state_probe as state11
from . import ruen_v11_trial as trial
from . import ruen_v11_persistent_review_f7 as f7
from . import ruen_v11_cron_candidate_f13 as f13
from . import embedded_ruen_v11_blob as blob
from . import ruen_factory_languages as factory

PROTOCOL = 'BE6500_RUEN_V11_EMBEDDED_F19_INSTALL_0_1_39_80'
BUNDLE_FILE_SET = {'manifest.json','start.sh'} | {'payload/'+k+'.bin' for k in trial.UPLOAD}
SOURCE_MARKER = '# Public RN02 / 1.0.64 RAM-overlay preflight. No personal UCI fingerprints.\n'
END_MARKER = '[ ! -e '+trial.ROOT+' ] && [ ! -L '+trial.ROOT+' ] || exit 0\n'


def sha(raw:bytes)->str:
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ApprovedPackage:
    files:dict[str,bytes]
    startup:bytes
    preflight:str
    digest:str


def load_approved()->ApprovedPackage:
    """No filesystem lookup; package bytes are compiled into the Python app.

    Inspects ZIP names/metadata and each SHA, including the overall approved
    v11 digest. Refuses missing, duplicate, extra or mutated files.
    """
    try:
        raw=base64.b85decode(''.join(blob.BUNDLE_BASE85).encode('ascii'))
        if not 0 < len(raw) < 400000 or sha(raw)!=blob.BUNDLE_SHA256:
            raise ValueError('bundle sha')
        with zipfile.ZipFile(io.BytesIO(raw),'r') as z:
            entries=z.infolist()
            if len(entries)!=len(BUNDLE_FILE_SET) or {i.filename for i in entries}!=BUNDLE_FILE_SET:
                raise ValueError('file list')
            if any(i.is_dir() or i.flag_bits & 1 or i.file_size>300000 for i in entries):
                raise ValueError('invalid zip entry')
            manifest=json.loads(z.read('manifest.json'))
            if (manifest.get('protocol')!='BE6500_RUEN_V11_EMBEDDED_F19_1' or
                manifest.get('model')!='RN02' or manifest.get('firmware')!='1.0.64' or
                manifest.get('approved_payload_digest')!=f7.APPROVED_V11_DIGEST or
                set(manifest.get('payload_sha256',{})) != set(trial.UPLOAD)):
                raise ValueError('unknown manifest')
            files={k:z.read('payload/'+k+'.bin') for k in trial.UPLOAD}
            startup=z.read('start.sh')
        if any(type(b) is not bytes or not 0<len(b)<280000 or sha(b)!=manifest['payload_sha256'][k]
               for k,b in files.items()):
            raise ValueError('payload mismatch')
        if trial.OfflineReceipt(files).digest!=f7.APPROVED_V11_DIGEST:
            raise ValueError('payload-set digest')
        if not 0<len(startup)<70000 or b'\0' in startup or sha(startup)!=manifest['startup_sha256']:
            raise ValueError('script changed')
        script=startup.decode('utf-8')
        if script.count('mount -o bind')!=5 or script.count(SOURCE_MARKER)!=1 or script.count(END_MARKER)!=1:
            raise ValueError('script scope')
        if script.count('be6500-xmir9z-hold') or '/etc/crontabs/patches/' in script:
            raise ValueError('private baseline dependency')
        # These checks must survive in the boot script even after packaging.
        for marker in ('/etc/config/luci','uci.languages.ru','uci.languages.en',
                       'luci.main.lang','/proc/self/mountinfo','/data/be6500_ruen_v11_manager'):
            if marker not in script:
                if marker.startswith('uci.languages.'):
                    # Commands use `uci -q get luci.languages.*` rather than `uci.languages.*`.
                    if 'luci.languages.'+marker.split('.')[-1] in script: continue
                raise ValueError('missing safe preflight check')
        start=script.index(SOURCE_MARKER);end=script.index(END_MARKER)
        if not start < end or end-start>8000: raise ValueError('preflight bounds')
        preflight=script[start:end]+'printf "READY|EMBEDDED_V11\\n"\n'
        if len(preflight.encode('utf-8'))>8500:raise ValueError('preflight oversized')
        return ApprovedPackage(files,startup,preflight,f7.APPROVED_V11_DIGEST)
    except (ValueError,KeyError,TypeError,UnicodeError,RuntimeError,zipfile.BadZipFile,
            EOFError,IndexError,AssertionError):
        raise SafetyError('RU/EN v11: встроенные файлы повреждены либо не соответствуют эталону F19. '
                          'Никаких изменений на роутере.') from None


def _check_router(session, package):
    """Only read-only remote probes; no private config exported or hardcoded."""
    status=f18._read_status(session)
    if status != {'directory':'absent','enabled':'absent','cron_line':'absent'}:
        raise SafetyError('RU/EN v11 уже установлена либо обнаружены остатки нашей установки. '
                          'Повторная установка остановлена без изменений.')
    live=state11.inspect(session).flags
    if (live['owner']!='absent' or live['other_luci_mounts']!='no' or
        live['required_tools']!='yes' or live['tmpfs']!='yes' or
        any(live['mount_'+k]!='none' for k,_,_ in trial.MOUNTS)):
        raise SafetyError('RU/EN: обнаружены неизвестные или прежние RAM-монтирования. '
                          'Установка остановлена до изменения роутера.')
    # The read-only install preflight accepts the known factory state with
    # absent RU/EN options. F19 startup itself continues to require both.
    factory_preflight=factory.preflight_accept_missing(package.preflight)
    # This extra independent gate also prevents an unrecognised stock-template
    # variation from passing a lengthy remote installer preflight implicitly.
    try:
        f18._run(session,factory_preflight,'READY|EMBEDDED_V11\n',
                 'embedded_stock_templates_preflight',timeout=45)
    except SafetyError:
        raise SafetyError('Установка RU/EN остановлена: исходные веб-шаблоны или настройки языков '
                          'отличаются от проверенного варианта RN02 / 1.0.64. '
                          'Ничего не записано. Не изменяйте настройки вручную.') from None
    # Retain the tested F13 cron registration checks, but avoid the old
    # device-private F9–F12 prerequisite chain. This is all read-only.
    try:
        rc,out,err=session.run(f13.command(),timeout=45,limit=850)
        if rc!=0 or err.strip() or f13.classify(f13.parse(out)) != \
                'DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE':
            raise ValueError('cron state')
    except Exception:
        raise SafetyError('Установка остановлена: постоянный cron не соответствует проверенному '
                          'механизму автозапуска RN02. Данные роутера не менялись.') from None
    mode=factory.inspect_initial(session)
    f18._run(session,f18._cron_probe(),'READY\n','cron_preflight')
    # Persistent /data must be mounted read/write and have conservative free space;
    # no binary dump, persistent config or private partition read.
    cmd='\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        'awk \'$2=="/data" && $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/ {ok++} END{exit(ok!=1)}\' /proc/mounts || exit 12',
        'k=$(df -k /data 2>/dev/null | awk \'NR==2 {print $(NF-2)}\') || exit 13',
        'case "$k" in ""|*[!0-9]*) exit 14;; esac',
        '[ "$k" -ge 4096 ] || exit 15',
        'printf "SPACE_OK\\n"',
    ])
    f18._run(session,cmd,'SPACE_OK\n','data_space_preflight')
    return mode


def install(session):
    """Conservative F18 transaction using embedded F19-fixed signed payload.

    All old _stream/_commit/_cron_activate functions are reused byte-for-byte.
    Only absent RU/EN language options in /etc/config/luci may be added.
    No stock LuCI web templates, firewall, SSH, root password or NAND writes.
    """
    package=load_approved() # fail offline before contacting the router
    mode=_check_router(session,package) # fail remotely without write on variants
    f18._run(session,f18._stage_init(),'STAGED\n','create_own_directory')
    factory.stage_marker(session,mode)
    for key in trial.UPLOAD:
        f18._stream(session,f18.STAGE+'/payload/'+key+'.bin',package.files[key],key)
    f18._stream(session,f18.STAGE+'/start.sh',package.startup,'start_script')
    f18._run(session,f18._commit(package.files,package.startup),
             'COMMITTED\n','commit_payload')
    # The ownership marker is already committed. Only now may UCI be touched.
    # On interruption the marker permits a narrowly scoped cleanup later.
    factory.apply_initial(session)
    f18._run(session,f18._cron_activate(),'INSTALLED\n','add_one_cron_entry')
    status=f18._read_status(session)
    if status!={'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('RU/EN: после установки состояние не подтверждено. Не повторять операцию.')
    try:
        rc,out,err=session.run('/bin/sh '+f18.ROOT+'/start.sh',timeout=120,limit=256)
        now=state11.inspect(session).flags
    except Exception:
        from .ruen_v11_clean_release import Receipt
        return Receipt('INSTALLED_START_UNCERTAIN','yes','unknown',mode)
    from .ruen_v11_clean_release import Receipt
    if (rc==0 and not err.strip() and now['owner']=='ours' and
        now['other_luci_mounts']=='no' and
        all(now['mount_'+name]=='ours' for name,_,_ in trial.MOUNTS)):
        return Receipt('INSTALLED_F19_AND_FIVE_MOUNTS_ACTIVE','yes','five',mode)
    return Receipt('INSTALLED_BUT_MOUNTS_NOT_VERIFIED','yes','unknown',mode)
