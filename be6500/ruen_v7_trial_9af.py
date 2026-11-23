"""9AF: temporary v7 trial. Seven replacement payloads, four RAM bind mounts.

No persistent writes by this code. Changing language through the router's own
web form MAY persist UCI, therefore select zh_cn before cancellation.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from zipfile import BadZipFile

from .core import SafetyError
from .ruen_live_rebase import load_9aa, _verified_zip_bytes
from .ruen_screen_rebase_9ae import (load_9ad, load_v7, patch_screen,
                                      PROTOCOL as P9AE, sha)
from .ruen_trial_9ac import (load_private_pair, _inventory_gate, _preflight,
                              _exec, ROOT as OLD_ROOT, MARK as OLD_MARK)
from .ruen_originals_backup import TARGETS
from .ruen_screen_backup_9ad import TARGETS as SCREEN_TARGETS
from .xmir_one_byte_switch import create_plan
from .router_language_diagnostics import inspect_language_inventory

PROTOCOL='BE6500_RUEN_V7_RAM_TRIAL_9AF'
EXPECTED='8b8888a25aed58fb25e974b4ca3b2e7d5f286a01ba8b2c337249faabf671098d'
ROOT='/tmp/be6500_ruen_9af'
OWNER='BE6500_RUEN_9AF_OWNED_DIRECTORY'
BASE='/usr/lib/lua/luci/'
MOUNTS=(
 ('i18n', BASE+'i18n', ROOT+'/mirror/i18n'),
 ('inc', BASE+'view/web/inc', ROOT+'/mirror/inc'),
 ('index', BASE+'view/web/index.htm', ROOT+'/mirror/index.htm'),
 ('apindex', BASE+'view/web/apindex.htm', ROOT+'/mirror/apindex.htm'),
)
UPLOAD=('ru','en','gjs','sysinfo','sysinfo_ap','index','apindex')
MAX_SIZE={'ru':270000,'en':270000,'gjs':100000,'sysinfo':150000,
          'sysinfo_ap':150000,'index':120000,'apindex':70000,'wifi':170000}


def load_9ae(b9aa, b9ab, b9ad, b9ae):
    """Verify all four private files and compare each payload to independently
    reconstructed expected bytes. This never connects to the router.
    """
    m9aa, _ = load_9aa(Path(b9aa))
    mfrom9ab, old5 = load_private_pair(b9aa,b9ab)
    m9ad, originals3 = load_9ad(b9ad)
    if (m9aa['baseline_luci_sha256'] != m9ad['luci_sha256'] or
        m9aa['baseline_firewall_sha256'] != m9ad['firewall_sha256'] or
        mfrom9ab != m9aa):
        raise SafetyError('9AF: приватные резервные копии относятся к разным состояниям.')
    p=Path(b9ae)
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>1_400_000:
            raise ValueError('9ae size')
        blob=p.read_bytes()
        if sha(blob)!=EXPECTED:raise ValueError('9ae digest')
        z=_verified_zip_bytes(blob,9,1_400_000)
        try:
            if set(z.namelist())!={'recipe.json'}|{'payload/'+k+'.bin' for k in MAX_SIZE}:
                raise ValueError('9ae members')
            recipe=json.loads(z.read('recipe.json'))
            if (recipe.get('protocol')!=P9AE or
                recipe.get('device')!='Xiaomi BE6500 RN02' or
                recipe.get('firmware')!='MiWiFi 1.0.64' or
                recipe.get('kind')!='PRIVATE_OFFLINE_V7_CANDIDATE_NOT_INSTALLER' or
                recipe.get('install_authorized') is not False or
                recipe.get('factory_origin_asserted') is not False or
                recipe.get('router_write')!='NONE' or
                recipe.get('reversible_screen_changes')!=32 or
                recipe.get('approved_pairs_preserved')!=261 or
                recipe.get('private_baseline_9aa_sha256')!=sha(Path(b9aa).read_bytes()) or
                recipe.get('private_rebase_9ab_sha256')!=sha(Path(b9ab).read_bytes()) or
                recipe.get('private_screen_9ad_sha256')!=sha(Path(b9ad).read_bytes()) or
                recipe.get('sources')!=m9ad['files'] or
                set(recipe.get('targets',{}))!=set(MAX_SIZE)):
                raise ValueError('9ae recipe')
            files={}
            for key,limit in MAX_SIZE.items():
                data=z.read('payload/'+key+'.bin')
                item=recipe['targets'][key]
                if (len(data)>limit or item!={'sha256':sha(data),'size':len(data),
                                               'name':'payload/'+key+'.bin'}):
                    raise ValueError('9ae payload')
                files[key]=data
        finally:z.close()
        # Verify exact bytes of all five earlier patches and the three v7 files.
        for k in ('gjs','sysinfo','sysinfo_ap'):
            if files[k]!=old5[k]:raise ValueError('prior template drift')
        v7=load_v7()
        if files['ru']!=v7['ru'] or files['en']!=v7['en']:
            raise ValueError('language catalogs drift')
        for key,name in (('index','index.htm'),('apindex','apindex.htm')):
            patched,count=patch_screen(name,originals3[key])
            if count!=16 or files[key]!=patched:raise ValueError('screen patch drift')
        if files['wifi']!=originals3['wifi']:raise ValueError('wifi should be unmodified')
    except (OSError,ValueError,TypeError,KeyError,BadZipFile,UnicodeError,RuntimeError):
        raise SafetyError('9AF: приватный пакет 9AE не соответствует сохранённым копиям; отказ.') from None
    return m9aa,m9ad,files


def _mount_scan():
    """Mounts in our paths and their ancestors must be absent preflight."""
    return (r'''awk '$5 ~ /^\/usr\/lib\/lua\/luci(\/|$)/ {bad++} '''
            r'''END{exit (bad!=0)}' /proc/self/mountinfo''')


def _old_trial_residue_gate():
    """Read-only acceptance of our verified, unmounted 9AC RAM workspace.

    9AC deliberately unmounts without removing its own /tmp files. Earlier
    9AF versions accidentally demanded the *directory* be absent, even
    though a completed 9AC trial leaves a harmless owned workspace behind.
    Never unlink, remount, read payload bytes, or accept an unowned path.
    """
    d = OLD_ROOT
    lines = [
        'if [ -e '+d+' ] || [ -L '+d+' ]; then',
        '  [ -d '+d+' ] && [ ! -L '+d+' ] || exit 44',
        '  [ "$(stat -c %a:%u:%g '+d+' 2>/dev/null)" = "700:0:0" ] || exit 44',
        '  [ -f '+d+'/owner ] && [ ! -L '+d+'/owner ] || exit 44',
        '  [ "$(stat -c %a:%u:%g:%h '+d+'/owner 2>/dev/null)" = "600:0:0:1" ] || exit 44',
        '  [ "$(cat '+d+'/owner 2>/dev/null)" = '+OLD_MARK+' ] || exit 44',
        '  for x in '+d+'/payload '+d+'/mirror '+d+'/mirror/i18n '+d+'/mirror/inc; do',
        '    [ -d "$x" ] && [ ! -L "$x" ] || exit 44',
        '    [ "$(stat -c %a:%u:%g "$x" 2>/dev/null)" = "700:0:0" ] || exit 44',
        '  done',
        f"  awk '$5==\"{d}\" || index($5, \"{d}/\")==1 {{bad++}} END {{exit (bad!=0)}}' /proc/self/mountinfo || exit 44",
        'fi',
    ]
    return '\n'.join(lines)


def _preflight_v7(plan,m9aa,m9ad):
    old=_preflight(None,plan,m9aa)
    if not old.endswith('printf "READY|BE6500_RUEN_RAM_TRIAL_9AC\\n"'):
        raise SafetyError('9AF: проверка исходных файлов 9AA неожиданно изменилась.')
    lines=old.splitlines()[:-1]
    # Replace ONLY the legacy 9AC's strict absence check. Its working tree
    # persists by design after a successful cancellation; all other 9AC
    # integrity checks remain exactly as before.
    legacy_check='[ ! -e '+OLD_ROOT+' ] && [ ! -L '+OLD_ROOT+' ] || exit 44'
    if lines.count(legacy_check) != 1:
        raise SafetyError('9AF: неожиданное изменение 9AC preflight; отказ.')
    lines[lines.index(legacy_check)] = _old_trial_residue_gate()
    lines += [
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 60',
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 61',
        _mount_scan()+' || exit 62',
        '[ -d /usr/lib/lua/luci/view/web ] && [ ! -L /usr/lib/lua/luci/view/web ] || exit 63',
        '[ -d /usr/lib/lua/luci/view/web/setting ] && [ ! -L /usr/lib/lua/luci/view/web/setting ] || exit 64',
    ]
    for i,(k,path,maxsz) in enumerate(SCREEN_TARGETS):
        item=m9ad['files'][k]
        if item.get('path')!=path:raise SafetyError('9AF: недопустимый путь исходного экрана.')
        lines += [
            f'[ -f {path} ] && [ ! -L {path} ] || exit {65+3*i}',
            f'[ "$(sha256sum {path} | cut -d " " -f1)" = {item["sha256"]} ] || exit {66+3*i}',
            f'[ "$(stat -c %a:%u:%g:%s:%h {path})" = "{item["mode"]}:{item["uid"]}:{item["gid"]}:{item["size"]}:1" ] || exit {67+3*i}',
        ]
    lines += [f'printf "READY|{PROTOCOL}\\n"']
    return '\n'.join(lines)


def _stream(session,key,raw):
    if key not in UPLOAD or not isinstance(raw,bytes) or len(raw)>MAX_SIZE[key]:
        raise SafetyError('9AF: неподтверждённые данные пробного файла.')
    dest=ROOT+'/payload/'+key+'.bin'
    cmd=('test -f '+ROOT+'/owner && [ ! -L '+ROOT+'/owner ] && '
         '[ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] && '
         '[ ! -e '+dest+' ] && [ ! -L '+dest+' ] && umask 077 && cat > '+dest)
    chan=None
    try:
        tr=session.transport
        if tr is None or not tr.is_authenticated():raise ValueError('not authenticated')
        chan=tr.open_session(timeout=10)
        chan.settimeout(20)
        chan.exec_command(cmd)
        for i in range(0,len(raw),8192):chan.sendall(raw[i:i+8192])
        chan.shutdown_write()
        deadline=time.monotonic()+30
        while not chan.exit_status_ready():
            if time.monotonic()>deadline:raise ValueError('timeout')
            time.sleep(.04)
        if chan.recv_exit_status()!=0 or chan.recv_ready() or chan.recv_stderr_ready():
            raise ValueError('upload failed')
    except Exception:
        raise SafetyError('9AF: передача файла в RAM прервана; состояние неизвестно. Не повторяйте вслепую.') from None
    finally:
        if chan is not None:chan.close()
    _run_v7_step(session,'[ -f '+dest+' ] && [ ! -L '+dest+' ] && '
          '[ "$(stat -c %s '+dest+')" = '+str(len(raw))+' ] && '
          '[ "$(sha256sum '+dest+' | cut -d " " -f1)" = '+sha(raw)+' ] && '
          'printf "OK\n"',step='verify_upload_'+key,expected='OK\n',timeout=45)


def _own_mounts_guard():
    """Fail closed if a mount exists with unexpected identity or any stacked mount."""
    lines=['[ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ] && '
           '[ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 11']
    for key,dest,src in MOUNTS:
        lines += [
            f'n=$(awk \'$5=="{dest}"{{n++}} END{{print n+0}}\' /proc/self/mountinfo) || exit 12',
            'case "$n" in 0) ;; 1) '
            f'[ "$(stat -c %d:%i {src})" = "$(stat -c %d:%i {dest})" ] || exit 13;; '
            '*) exit 14;; esac',
        ]
    return lines


def _unmount_reverse():
    """Only after a validated four-mount topology; validated partial recovery."""
    out=[]
    for key,dest,src in reversed(MOUNTS):
        out += [f'if awk \'$5=="{dest}"{{n++}} END{{exit (n!=1)}}\' /proc/self/mountinfo; then',
                f'  [ "$(stat -c %d:%i {src})" = "$(stat -c %d:%i {dest})" ] || exit 73',
                f'  umount {dest} || exit 74',
                'fi']
    return out


def _start_script(files,m9aa,m9ad):
    lines=[
        '[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 10',
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 19',
        _mount_scan()+' || exit 20',
        f'cp -a {BASE}i18n/. {ROOT}/mirror/i18n/ || exit 21',
        f'cp -a {BASE}view/web/inc/. {ROOT}/mirror/inc/ || exit 22',
    ]
    for k,path,_,_ in TARGETS:
        dst=ROOT+'/mirror/'+('i18n/base.'+k+'.lmo' if k in ('ru','en') else 'inc/'+path.rsplit('/',1)[-1])
        meta=m9aa['files'][k]['meta']
        mode=meta['mode'] if meta else '644'
        uid=meta['uid'] if meta else 0
        gid=meta['gid'] if meta else 0
        lines += [f'[ ! -L {dst} ] || exit 23',
                  f'cp {ROOT}/payload/{k}.bin {dst} || exit 24',
                  f'chmod {mode} {dst} && chown {uid}:{gid} {dst} || exit 25',
                  f'[ "$(sha256sum {dst} | cut -d " " -f1)" = {sha(files[k])} ] || exit 26']
    for k in ('index','apindex'):
        dst=ROOT+'/mirror/'+k+'.htm'
        meta=m9ad['files'][k]
        lines += [f'[ ! -e {dst} ] && [ ! -L {dst} ] || exit 27',
                  f'cp {ROOT}/payload/{k}.bin {dst} || exit 28',
                  f'chmod {meta["mode"]} {dst} && chown {meta["uid"]}:{meta["gid"]} {dst} || exit 29',
                  f'[ "$(sha256sum {dst} | cut -d " " -f1)" = {sha(files[k])} ] || exit 30']
    # At the final moment verify exact live source bytes once more.
    lines += [
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 31',
        _mount_scan()+' || exit 32',
    ]
    for key,path,_,_ in TARGETS:
        entry=m9aa['files'][key]
        if entry['present']:
            lines += [f'[ "$(sha256sum {path} | cut -d " " -f1)" = {entry["meta"]["sha256"]} ] || exit 33']
        else:
            lines += [f'[ ! -e {path} ] && [ ! -L {path} ] || exit 34']
    for k,entry in m9ad['files'].items():
        path=entry['path']
        lines += [f'[ "$(sha256sum {path} | cut -d " " -f1)" = {entry["sha256"]} ] || exit 35']
    # Any mount failure triggers a guarded cleanup of *only* verified owned mounts.
    lines += ['rollback() {']
    lines += ['  '+l for l in _own_mounts_guard()]
    lines += ['  '+l for l in _unmount_reverse()]
    lines += ['}']
    for key,dst,src in MOUNTS:
        lines += [f'mount -o bind {src} {dst} || {{ rollback; exit 40; }}',
                  f'[ "$(stat -c %d:%i {src})" = "$(stat -c %d:%i {dst})" ] || {{ rollback; exit 41; }}']
    for key,dst,src in MOUNTS:
        lines += [f'n=$(awk \'$5=="{dst}"{{n++}} END{{print n+0}}\' /proc/self/mountinfo)',
                  '[ "$n" = 1 ] || { rollback; exit 42; }']
    for k,path,_,_ in TARGETS:
        lines += [f'[ "$(sha256sum {path} | cut -d " " -f1)" = {sha(files[k])} ] || {{ rollback; exit 43; }}']
    for k in ('index','apindex'):
        dest=BASE+'view/web/'+k+'.htm'
        lines += [f'[ "$(sha256sum {dest} | cut -d " " -f1)" = {sha(files[k])} ] || {{ rollback; exit 44; }}']
    lines += [f'printf "MOUNTED|{PROTOCOL}\\n"']
    return '\n'.join(lines)



def _staged_scripts(files, m9aa, m9ad):
    """Split the already audited 9AF start script at exact boundaries.

    Copies to the RAM mirror are completed and verified before the final,
    separately guarded four-mount transaction. All guards and rollback commands
    from _start_script stay intact. Never delete partial /tmp state here.
    """
    lines = _start_script(files, m9aa, m9ad).splitlines()
    i18n = f'cp -a {BASE}i18n/. {ROOT}/mirror/i18n/ || exit 21'
    inc = f'cp -a {BASE}view/web/inc/. {ROOT}/mirror/inc/ || exit 22'
    final = '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 31'
    if any(lines.count(x) != 1 for x in (i18n, inc, final)):
        raise SafetyError('9AF: не удалось подтвердить границы безопасных этапов.')
    a, b, c = (lines.index(x) for x in (i18n, inc, final))
    if not (a == 3 and b == a+1 and c > b+1):
        raise SafetyError('9AF: неожиданная структура сценария монтирования; отказ.')
    guard = lines[:a]
    phase_i18n = guard + lines[a:b] + [f'printf "I18N_READY|{PROTOCOL}\\n"']
    phase_inc = guard + lines[b:c] + [f'printf "PAYLOAD_READY|{PROTOCOL}\\n"']
    phase_mount = guard + lines[c:]
    if ('mount -o bind' in '\n'.join(phase_i18n+phase_inc) or
            '\n'.join(phase_mount).count('mount -o bind') != 4):
        raise SafetyError('9AF: нарушена граница защищённой операции монтирования.')
    return tuple('\n'.join(x) for x in (phase_i18n, phase_inc, phase_mount))


def _run_v7_step(session, script, step, expected, *, timeout=45):
    """Preserve an allowlisted error category and stage without remote output.

    An SSH timeout can leave a command running remotely. We do not retry or
    clean up automatically; the owner must re-inspect before any new action.
    """
    try:
        rc, output, stderr = session.run(script, timeout=timeout, limit=1024)
    except Exception as exc:
        # Only allowlisted classifications, never raw transport exceptions or
        # remote stdout/stderr (which may carry private data), are returned.
        message = str(exc)
        kind = ('TIMEOUT' if 'Тайм-аут SSH-команды' in message else
                'SSH_CHANNEL_OR_RUNTIME')
        raise SafetyError(f'9AF: step={step}, reason={kind}. '
                          'Состояние RAM неизвестно; не повторяйте установку. '
                          'Используйте проверку состояния 9AF только чтением.') from None
    if rc != 0 or stderr.strip() or output != expected:
        code = str(rc) if isinstance(rc,int) and 0 <= rc <= 255 else 'UNKNOWN'
        kind = 'REMOTE_EXIT' if rc != 0 else ('REMOTE_STDERR' if stderr.strip() else 'UNEXPECTED_REPLY')
        raise SafetyError(f'9AF: step={step}, reason={kind}, exit_code={code}. '
                          'Состояние RAM неизвестно; не повторяйте установку. '
                          'Используйте проверку состояния 9AF только чтением.')
    return output

def trial_start(session,b9l,b9aa,b9ab,b9ad,b9ae,*,web=None):
    m9aa,m9ad,files=load_9ae(b9aa,b9ab,b9ad,b9ae)
    plan=create_plan(b9l)
    if (m9aa['baseline_firewall_sha256']!=plan.disabled_sha or
        m9aa['baseline_luci_sha256']!=plan.luci_sha):
        raise SafetyError('9AF: копии 9L и 9AA не соответствуют одному состоянию.')
    # Disallow running while an existing XMiR or our own mounts are active.
    inv=inspect_language_inventory(session,verified_web=web)
    from .ruen_originals_backup import _gate_inventory
    _gate_inventory(inv)
    _inventory_gate(session,web)
    _run_v7_step(session,_preflight_v7(plan,m9aa,m9ad),
                 'preflight',expected='READY|'+PROTOCOL+'\n',timeout=60)
    _run_v7_step(session,('umask 077; [ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 2; '
          'mkdir -m 700 '+ROOT+' && mkdir -m 700 '+ROOT+'/payload '
          +ROOT+'/mirror '+ROOT+'/mirror/i18n '+ROOT+'/mirror/inc || exit 3; '
          "printf '%s' '"+OWNER+"' > "+ROOT+'/owner || exit 4; printf "READY\\n"'),
          'init_ram_workspace',expected='READY\n',timeout=45)
    for k in UPLOAD:_stream(session,k,files[k])
    stage_i18n,stage_payload,stage_mount=_staged_scripts(files,m9aa,m9ad)
    _run_v7_step(session,stage_i18n,'copy_i18n',
                 expected='I18N_READY|'+PROTOCOL+'\n',timeout=150)
    _run_v7_step(session,stage_payload,'copy_inc_and_verify_payloads',
                 expected='PAYLOAD_READY|'+PROTOCOL+'\n',timeout=150)
    _run_v7_step(session,stage_mount,'guarded_mount_transaction',
                 expected='MOUNTED|'+PROTOCOL+'\n',timeout=100)
    return Receipt('TRIAL_V7_MOUNTED_VOLATILE_FILES_ONLY','TMPFS_BIND_ONLY')


def trial_cancel(session,*,web=None):
    lines=[
        '[ "$(id -u)" = 0 ] || exit 10',
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 12',
    ] + _own_mounts_guard()
    lines += [
        'n=$(awk \'$5=="/usr/lib/lua/luci/i18n"||$5=="/usr/lib/lua/luci/view/web/inc"||$5=="/usr/lib/lua/luci/view/web/index.htm"||$5=="/usr/lib/lua/luci/view/web/apindex.htm"{n++} END{print n+0}\' /proc/self/mountinfo)',
        'if [ "$n" = 0 ]; then printf "ALREADY_REMOVED|'+PROTOCOL+'\\n"; exit 0; fi',
    ]
    lines += _unmount_reverse()
    lines += [
        'n=$(awk \'$5=="/usr/lib/lua/luci/i18n"||$5=="/usr/lib/lua/luci/view/web/inc"||$5=="/usr/lib/lua/luci/view/web/index.htm"||$5=="/usr/lib/lua/luci/view/web/apindex.htm"{n++} END{print n+0}\' /proc/self/mountinfo)',
        '[ "$n" = 0 ] || exit 76',
        f'printf "REMOVED|{PROTOCOL}\\n"',
    ]
    result=_exec(session,'\n'.join(lines),timeout=55)
    if result=='REMOVED|'+PROTOCOL+'\n':return Receipt('TRIAL_V7_REMOVED','TMPFS_BIND_ONLY')
    if result=='ALREADY_REMOVED|'+PROTOCOL+'\n':return Receipt('TRIAL_V7_ALREADY_REMOVED','NONE')
    raise SafetyError('9AF: подтверждение снятия временных монтирований не получено.')


class Receipt:
    def __init__(self,state,router_write):self.state=state;self.router_write=router_write
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v7 volatile trial',
            'protocol='+PROTOCOL,'state='+self.state,
            'bound_private_package_sha256='+EXPECTED,
            'ram_overlay_survives_reboot=NO',
            'web_language_change_may_persist=YES','cancel_requires_zh_cn=YES',
            'permanent_ru_en_installed=NO','xmir_modified=NO',
            'ssh_root_modified=NO','firewall_modified=NO','router_reboot=NO',
            'router_write='+self.router_write,'private_contents_exported=NO',''))
