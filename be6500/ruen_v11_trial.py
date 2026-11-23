"""v11: temporary trial of pinned v11 payloads using five RAM bind mounts.

No persistent writes by this code. Changing language through the router's own
web form MAY persist UCI, therefore select zh_cn before cancellation.
"""
from __future__ import annotations

import time

from .core import SafetyError
from .ruen_screen_rebase_9ae import sha
from .ruen_v11_rebase import prepare_project, Receipt as OfflineReceipt, STOCK_DUALWAN_SHA, DUALWAN_PATH, MAX_SIZE
from .ruen_trial_9ac import (_inventory_gate, _preflight,
                              ROOT as OLD_ROOT, MARK as OLD_MARK)
from .ruen_originals_backup import TARGETS
from .ruen_screen_backup_9ad import TARGETS as SCREEN_TARGETS
from .router_language_diagnostics import inspect_language_inventory

PROTOCOL='BE6500_RUEN_V11_RAM_TRIAL'
ROOT='/tmp/be65v11'
OWNER='BE6500_RUEN_V11_OWNED_DIRECTORY'
BASE='/usr/lib/lua/luci/'
MOUNTS=(
 ('i18n', BASE+'i18n', ROOT+'/mirror/i18n'),
 ('inc', BASE+'view/web/inc', ROOT+'/mirror/inc'),
 ('index', BASE+'view/web/index.htm', ROOT+'/mirror/index.htm'),
 ('apindex', BASE+'view/web/apindex.htm', ROOT+'/mirror/apindex.htm'),
 ('wifi', BASE+'view/web/setting/wifi.htm', ROOT+'/mirror/wifi.htm'),
)
UPLOAD=('ru','en','gjs','sysinfo','sysinfo_ap','index','apindex','wifi','dualwan')
# Old Dropbear bounds an SSH exec request at 9000 bytes. Leave headroom.
MAX_EXEC_BYTES=8500



def _mount_scan():
    """Mounts in our paths and their ancestors must be absent preflight."""
    return (r'''awk '$5 ~ /^\/usr\/lib\/lua\/luci(\/|$)/ {bad++} '''
            r'''END{exit (bad!=0)}' /proc/self/mountinfo''')


def _old_trial_residue_gate():
    """Read-only acceptance of our verified, unmounted 9AC RAM workspace.

    9AC deliberately unmounts without removing its own /tmp files. Earlier
    trial versions accidentally demanded the *directory* be absent, even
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


def _preflight_v11(plan,m9aa,m9ad):
    old=_preflight(None,plan,m9aa)
    if not old.endswith('printf "READY|BE6500_RUEN_RAM_TRIAL_9AC\\n"'):
        raise SafetyError('v11: проверка исходных файлов 9AA неожиданно изменилась.')
    lines=old.splitlines()[:-1]
    # Replace ONLY the legacy 9AC's strict absence check. Its working tree
    # persists by design after a successful cancellation; all other 9AC
    # integrity checks remain exactly as before.
    legacy_check='[ ! -e '+OLD_ROOT+' ] && [ ! -L '+OLD_ROOT+' ] || exit 44'
    if lines.count(legacy_check) != 1:
        raise SafetyError('v11: неожиданное изменение 9AC preflight; отказ.')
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
        if item.get('path')!=path:raise SafetyError('v11: недопустимый путь исходного экрана.')
        lines += [
            f'[ -f {path} ] && [ ! -L {path} ] || exit {65+3*i}',
            f'[ "$(sha256sum {path} | cut -d " " -f1)" = {item["sha256"]} ] || exit {66+3*i}',
            f'[ "$(stat -c %a:%u:%g:%s:%h {path})" = "{item["mode"]}:{item["uid"]}:{item["gid"]}:{item["size"]}:1" ] || exit {67+3*i}',
        ]
    # The new fifth payload is within the already bind-mounted inc directory.
    # Reject a live stock mismatch before any RAM workspace is created.
    lines += [
        '[ -f '+DUALWAN_PATH+' ] && [ ! -L '+DUALWAN_PATH+' ] || exit 81',
        '[ "$(stat -c %s:%h '+DUALWAN_PATH+' 2>/dev/null)" = 10349:1 ] || exit 82',
        '[ "$(sha256sum '+DUALWAN_PATH+' | cut -d " " -f1)" = '+STOCK_DUALWAN_SHA+' ] || exit 83',
    ]
    lines += [f'printf "READY|{PROTOCOL}\\n"']
    return '\n'.join(lines)


def _stream(session,key,raw):
    if key not in UPLOAD or not isinstance(raw,bytes) or len(raw)>MAX_SIZE[key]:
        raise SafetyError('v11: неподтверждённые данные пробного файла.')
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
        raise SafetyError('v11: передача файла в RAM прервана; состояние неизвестно. Не повторяйте вслепую.') from None
    finally:
        if chan is not None:chan.close()
    _run_v11_step(session,'[ -f '+dest+' ] && [ ! -L '+dest+' ] && '
          '[ "$(stat -c %s '+dest+')" = '+str(len(raw))+' ] && '
          '[ "$(sha256sum '+dest+' | cut -d " " -f1)" = '+sha(raw)+' ] && '
          'printf "OK\n"',step='verify_upload_'+key,expected='OK\n',timeout=45)


def _inode_helper():
    return ("same_inode() { [ -e \"$1\" ] && [ -e \"$2\" ] && [ ! -L \"$1\" ] && [ ! -L \"$2\" ] || return 1; "
            "a=$(stat -c %d:%i \"$1\" 2>/dev/null) || return 1; b=$(stat -c %d:%i \"$2\" 2>/dev/null) || return 1; "
            "[ -n \"$a\" ] && [ -n \"$b\" ] && [ \"$a\" = \"$b\" ]; }\n")


def _own_mounts_guard():
    """Fail closed if a mount exists with unexpected identity or any stacked mount."""
    lines=['[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] && [ "$(stat -c %a:%u:%g '+ROOT+' 2>/dev/null)" = 700:0:0 ] || exit 11',
           '[ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ] && '
           '[ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 11',
           '[ "$(stat -c %a:%u:%g:%h '+ROOT+'/owner 2>/dev/null)" = 600:0:0:1 ] || exit 11']
    excluded=' && '.join('$5!="'+dest+'"' for _,dest,_ in MOUNTS)
    lines += ["awk '$5 ~ /^\\/usr\\/lib\\/lua\\/luci(\\/|$)/ && " + excluded + " {bad++} END{exit (bad!=0)}' /proc/self/mountinfo || exit 15"]
    for key,dest,src in MOUNTS:
        lines += [
            f'n=$(awk \'$5=="{dest}"{{n++}} END{{print n+0}}\' /proc/self/mountinfo) || exit 12',
            'case "$n" in 0) ;; 1) '
            f'same_inode {src} {dest} || exit 13;; '
            '*) exit 14;; esac',
        ]
    return lines


def _unmount_reverse():
    """Only after a validated five-mount topology; validated partial recovery."""
    out=[]
    for key,dest,src in reversed(MOUNTS):
        out += [f'if awk \'$5=="{dest}"{{n++}} END{{exit (n!=1)}}\' /proc/self/mountinfo; then',
                f'  same_inode {src} {dest} || exit 73',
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
    # A separately pinned Stage8 file, not a sixth bind mount. The copied
    # mirror must still contain the original before replacing it in tmpfs.
    dst=ROOT+'/mirror/inc/dual-wan.htm'
    lines += [
        f'[ -f {dst} ] && [ ! -L {dst} ] || exit 80',
        f'[ "$(stat -c %s:%h {dst})" = 10349:1 ] || exit 81',
        f'[ "$(sha256sum {dst} | cut -d " " -f1)" = {STOCK_DUALWAN_SHA} ] || exit 82',
        # The stock metadata is captured BEFORE overwriting the RAM mirror.
        # BusyBox cp may replace an existing file's mode/owner with those of
        # the uploaded 0600 payload. Restore both explicitly; never mutate
        # DUALWAN_PATH itself. Keep this fail-closed on any mismatch.
        f'meta=$(stat -c %a:%u:%g {dst}) || exit 83',
        f'[ "$meta" = "$(stat -c %a:%u:%g {DUALWAN_PATH})" ] || exit 83',
        f'cp {ROOT}/payload/dualwan.bin {dst} || exit 84',
        'mode=${meta%%:*}; owner_group=${meta#*:}',
        f'chown "$owner_group" {dst} && chmod "$mode" {dst} || exit 85',
        f'[ "$(stat -c %a:%u:%g {dst})" = "$meta" ] || exit 87',
        f'[ "$(sha256sum {dst} | cut -d " " -f1)" = {sha(files["dualwan"])} ] || exit 86',
    ]
    for k in ('index','apindex','wifi'):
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
    lines += [f'[ "$(sha256sum {DUALWAN_PATH} | cut -d " " -f1)" = {STOCK_DUALWAN_SHA} ] || exit 36']
    # Revalidate workspace identity before first mount.
    # Define the same fatal guard ONCE. Re-run it before the first mount
    # and again before rollback. No checks removed, no extra SSH requests.
    lines += ['validate_owned_mounts() {']
    lines += ['  '+l for l in _own_mounts_guard()]
    lines += ['}', 'validate_owned_mounts']
    # Any mount failure triggers a guarded cleanup of *only* verified owned mounts.
    lines += ['rollback() {', '  validate_owned_mounts']
    lines += ['  '+l for l in _unmount_reverse()]
    lines += ['}']
    for key,dst,src in MOUNTS:
        lines += [f'mount -o bind {src} {dst} || {{ rollback; exit 40; }}',
                  f'same_inode {src} {dst} || {{ rollback; exit 41; }}']
    for key,dst,src in MOUNTS:
        lines += [f'n=$(awk \'$5=="{dst}"{{n++}} END{{print n+0}}\' /proc/self/mountinfo)',
                  '[ "$n" = 1 ] || { rollback; exit 42; }']
    for k,path,_,_ in TARGETS:
        lines += [f'[ "$(sha256sum {path} | cut -d " " -f1)" = {sha(files[k])} ] || {{ rollback; exit 43; }}']
    for k in ('index','apindex','wifi'):
        dest=next(path for key,path,_ in SCREEN_TARGETS if key==k)
        lines += [f'[ "$(sha256sum {dest} | cut -d " " -f1)" = {sha(files[k])} ] || {{ rollback; exit 44; }}']
    lines += [f'[ "$(sha256sum {DUALWAN_PATH} | cut -d " " -f1)" = {sha(files["dualwan"])} ] || {{ rollback; exit 45; }}']
    lines += [f'printf "MOUNTED|{PROTOCOL}\\n"']
    return '\n'.join(lines)



def _staged_scripts(files, m9aa, m9ad):
    """Split the already audited v11 start script at exact boundaries.

    Copies to the RAM mirror are completed and verified before the final,
    separately guarded five-mount transaction. All guards and rollback commands
    from _start_script stay intact. Never delete partial /tmp state here.
    """
    lines = _start_script(files, m9aa, m9ad).splitlines()
    i18n = f'cp -a {BASE}i18n/. {ROOT}/mirror/i18n/ || exit 21'
    inc = f'cp -a {BASE}view/web/inc/. {ROOT}/mirror/inc/ || exit 22'
    final = '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 31'
    if any(lines.count(x) != 1 for x in (i18n, inc, final)):
        raise SafetyError('v11: не удалось подтвердить границы безопасных этапов.')
    a, b, c = (lines.index(x) for x in (i18n, inc, final))
    if not (a == 3 and b == a+1 and c > b+1):
        raise SafetyError('v11: неожиданная структура сценария монтирования; отказ.')
    guard = lines[:a]
    phase_i18n = guard + lines[a:b] + [f'printf "I18N_READY|{PROTOCOL}\\n"']
    phase_inc = guard + lines[b:c] + [f'printf "PAYLOAD_READY|{PROTOCOL}\\n"']
    phase_mount = guard + lines[c:]
    if ('mount -o bind' in '\n'.join(phase_i18n+phase_inc) or
            '\n'.join(phase_mount).count('mount -o bind') != 5):
        raise SafetyError('v11: нарушена граница защищённой операции монтирования.')
    return tuple('\n'.join(x) for x in (phase_i18n, phase_inc, phase_mount))


def _bounded_command(script, step):
    cmd = _inode_helper() + script
    if len(cmd.encode('utf-8')) > MAX_EXEC_BYTES:
        raise SafetyError(f'v11: step={step}, reason=LOCAL_COMMAND_TOO_LONG. Команда не отправлена.')
    return cmd


def _run_v11_step(session, script, step, expected, *, timeout=45):
    """Preserve an allowlisted error category and stage without remote output.

    An SSH timeout can leave a command running remotely. We do not retry or
    clean up automatically; the owner must re-inspect before any new action.
    """
    cmd = _bounded_command(script, step)
    try:
        rc, output, stderr = session.run(cmd, timeout=timeout, limit=1024)
    except Exception as exc:
        # Only allowlisted classifications, never raw transport exceptions or
        # remote stdout/stderr (which may carry private data), are returned.
        message = str(exc)
        kind = ('TIMEOUT' if 'Тайм-аут SSH-команды' in message else
                'SSH_CHANNEL_OR_RUNTIME')
        raise SafetyError(f'v11: step={step}, reason={kind}. '
                          'Состояние RAM неизвестно; не повторяйте установку. '
                          'Используйте проверку состояния v11 только чтением.') from None
    if rc != 0 or stderr.strip() or (expected is not None and output != expected):
        code = str(rc) if isinstance(rc,int) and 0 <= rc <= 255 else 'UNKNOWN'
        kind = 'REMOTE_EXIT' if rc != 0 else ('REMOTE_STDERR' if stderr.strip() else 'UNEXPECTED_REPLY')
        raise SafetyError(f'v11: step={step}, reason={kind}, exit_code={code}. '
                          'Состояние RAM неизвестно; не повторяйте установку. '
                          'Используйте проверку состояния v11 только чтением.')
    return output

def trial_start(session,project_path,*,web=None):
    plan,m9aa,m9ad,files=prepare_project(project_path)
    bound=OfflineReceipt(files).digest
    # Validate command sizes BEFORE any router access or creation of RAM files.
    preflight = _preflight_v11(plan,m9aa,m9ad)
    stage_i18n,stage_payload,stage_mount=_staged_scripts(files,m9aa,m9ad)
    for step, script in (('preflight',preflight), ('copy_i18n',stage_i18n),
                         ('copy_inc_and_verify_payloads',stage_payload),
                         ('guarded_mount_transaction',stage_mount)):
        _bounded_command(script, step)
    # Disallow running while an existing XMiR or our own mounts are active.
    inv=inspect_language_inventory(session,verified_web=web)
    from .ruen_originals_backup import _gate_inventory
    _gate_inventory(inv)
    _inventory_gate(session,web)
    _run_v11_step(session,preflight,
                 'preflight',expected='READY|'+PROTOCOL+'\n',timeout=60)
    _run_v11_step(session,('umask 077; [ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 2; '
          'mkdir -m 700 '+ROOT+' && mkdir -m 700 '+ROOT+'/payload '
          +ROOT+'/mirror '+ROOT+'/mirror/i18n '+ROOT+'/mirror/inc || exit 3; '
          "printf '%s' '"+OWNER+"' > "+ROOT+'/owner || exit 4; printf "READY\\n"'),
          'init_ram_workspace',expected='READY\n',timeout=45)
    for k in UPLOAD:_stream(session,k,files[k])
    _run_v11_step(session,stage_i18n,'copy_i18n',
                 expected='I18N_READY|'+PROTOCOL+'\n',timeout=150)
    _run_v11_step(session,stage_payload,'copy_inc_and_verify_payloads',
                 expected='PAYLOAD_READY|'+PROTOCOL+'\n',timeout=150)
    _run_v11_step(session,stage_mount,'guarded_mount_transaction',
                 expected='MOUNTED|'+PROTOCOL+'\n',timeout=100)
    return Receipt('TRIAL_V11_MOUNTED_VOLATILE_FILES_ONLY','TMPFS_BIND_ONLY',bound)


def trial_cancel(session,*,web=None):
    lines=[
        '[ "$(id -u)" = 0 ] || exit 10',
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 12',
    ] + _own_mounts_guard()
    lines += [
        'n=$(awk \'$5=="/usr/lib/lua/luci/i18n"||$5=="/usr/lib/lua/luci/view/web/inc"||$5=="/usr/lib/lua/luci/view/web/index.htm"||$5=="/usr/lib/lua/luci/view/web/apindex.htm"||$5=="/usr/lib/lua/luci/view/web/setting/wifi.htm"{n++} END{print n+0}\' /proc/self/mountinfo)',
        'if [ "$n" = 0 ]; then printf "ALREADY_REMOVED|'+PROTOCOL+'\\n"; exit 0; fi',
    ]
    lines += _unmount_reverse()
    lines += [
        'n=$(awk \'$5=="/usr/lib/lua/luci/i18n"||$5=="/usr/lib/lua/luci/view/web/inc"||$5=="/usr/lib/lua/luci/view/web/index.htm"||$5=="/usr/lib/lua/luci/view/web/apindex.htm"||$5=="/usr/lib/lua/luci/view/web/setting/wifi.htm"{n++} END{print n+0}\' /proc/self/mountinfo)',
        '[ "$n" = 0 ] || exit 76',
        f'printf "REMOVED|{PROTOCOL}\\n"',
    ]
    result=_run_v11_step(session,'\n'.join(lines),'cancel',expected=None,timeout=55)
    if result=='REMOVED|'+PROTOCOL+'\n':return Receipt('TRIAL_V11_REMOVED','TMPFS_BIND_ONLY')
    if result=='ALREADY_REMOVED|'+PROTOCOL+'\n':return Receipt('TRIAL_V11_ALREADY_REMOVED','NONE')
    raise SafetyError('v11: подтверждение снятия временных монтирований не получено.')


class Receipt:
    def __init__(self,state,router_write,bound=None):self.state=state;self.router_write=router_write;self.bound=bound
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 volatile trial',
            'protocol='+PROTOCOL,'state='+self.state,
            'bound_payload_set_sha256='+(self.bound or 'NOT_APPLICABLE'),
            'ram_overlay_survives_reboot=NO',
            'web_language_change_may_persist=YES','cancel_requires_zh_cn=YES',
            'permanent_ru_en_installed=NO','xmir_modified=NO',
            'ssh_root_modified=NO','firewall_modified=NO','router_reboot=NO',
            'router_write='+self.router_write,'private_contents_exported=NO',''))
