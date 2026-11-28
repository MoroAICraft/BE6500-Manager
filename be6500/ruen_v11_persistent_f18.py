"""F18 practical RU/EN v11: owned data payload + optional stock-cron autostart.

Never changes firmware, NAND partitions, firewall, SSH, or stock LuCI files.
The crontab is modified only with explicit GUI confirmation and strict guards.
No reboot is performed. The first reboot result remains unverified until observed.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass

from .core import SafetyError
from . import ruen_v11_rebase as v11
from . import ruen_v11_trial as trial
from . import ruen_v11_cron_candidate_f13 as f13
from . import ruen_v11_persistent_review_f7 as f7
from . import ruen_v11_state_probe as state11

PROTOCOL = 'BE6500_RUEN_V11_PERSISTENT_CRON_F18'
ROOT = '/data/be6500_ruen_v11_manager'
STAGE = ROOT + '.pending'
CRON = '/etc/crontabs/root'
OWNER = 'BE6500_RUEN_V11_MANAGER_1_0_64_OWNER'
LINE = '* * * * * /bin/sh ' + ROOT + '/start.sh >/dev/null 2>&1'
TMP_CRON = '/etc/crontabs/.be6500_ruen_v11_root.tmp'
LANG_GUARD = 'case "$(uci -q get luci.main.lang 2>/dev/null)" in zh_cn|ru|en) ;; *) exit 19;; esac'


def _sha(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def _run(session, command:str, expected:str|None, step:str, timeout=45, limit=500):
    if len(command.encode('utf-8'))>8500:
        raise SafetyError('F18: команда превысила лимит SSH. Без изменений.')
    try:
        code,out,err=session.run(command,timeout=timeout,limit=limit)
    except Exception:
        raise SafetyError('F18: неопределённый результат SSH на этапе '+step+'. НЕ повторяйте действие; сначала проверьте состояние.') from None
    if code!=0 or err.strip() or (expected is not None and out!=expected):
        if step == 'cron_preflight' and code == 15:
            raise SafetyError('RU/EN: файл расписания root cron имеет неподтверждённые '
                              'права, владельца или число ссылок. Установка остановлена '
                              'ДО записи. Для диагностики достаточно метаданных '
                              'stat -c %a:%u:%g:%h /etc/crontabs/root; содержимое cron '
                              'и пароли передавать не нужно.')
        raise SafetyError('F18: отказ на этапе '+step+' (код '+str(code if isinstance(code,int) else '?')+'). '
                          'Не повторяйте действие до проверки состояния.')
    return out


def _stream(session, destination:str, data:bytes, step:str):
    """Fixed destination paths only; direct authenticated SSH stdin, no shell escaping of bytes."""
    if not destination.startswith(STAGE+'/') or '\n' in destination or "'" in destination:
        raise SafetyError('F18: неверная цель передачи.')
    if len(data)>280000 or not data:
        raise SafetyError('F18: недопустимый размер файла.')
    # The staging directory has been created by us with owner marker.
    cmd = ('[ -d '+STAGE+' ] && [ ! -L '+STAGE+' ] && '
           '[ "$(stat -c %a:%u:%g '+STAGE+' 2>/dev/null)" = 700:0:0 ] && '
           '[ -f '+STAGE+'/owner ] && [ ! -L '+STAGE+'/owner ] && '
           '[ "$(cat '+STAGE+'/owner 2>/dev/null)" = '+OWNER+' ] && '
           '[ ! -e '+destination+' ] && [ ! -L '+destination+' ] && '
           'umask 077 && cat > '+destination)
    channel=None
    try:
        transport=session.transport
        if transport is None or not transport.is_authenticated():raise ValueError('not authenticated')
        channel=transport.open_session(timeout=10)
        channel.settimeout(25)
        channel.exec_command(cmd)
        for i in range(0,len(data),4096):channel.sendall(data[i:i+4096])
        channel.shutdown_write()
        deadline=time.monotonic()+55
        while not channel.exit_status_ready():
            if time.monotonic()>deadline:raise ValueError('timeout')
            time.sleep(.05)
        if channel.recv_exit_status()!=0 or channel.recv_ready() or channel.recv_stderr_ready():
            raise ValueError('upload failed')
    except Exception:
        raise SafetyError('F18: передача '+step+' прервана. Состояние папки подготовки неизвестно; не повторяйте установку.') from None
    finally:
        if channel is not None:channel.close()
    _run(session, '[ -f '+destination+' ] && [ ! -L '+destination+' ] && '
         '[ "$(stat -c %s:%u:%g:%h '+destination+')" = '+str(len(data))+':0:0:1 ] && '
         '[ "$(sha256sum '+destination+' | cut -d " " -f1)" = '+_sha(data)+' ] && printf "OK\\n"',
         'OK\n','verify_'+step)


def _language_adjust(script:str,expected:int)->str:
    """For autostart only, allow already persisted language ru/en/zh_cn.

    Existing manually invoked v11 trials keep their zh_cn-only guards.
    """
    matches=re.findall(r'^\[ "\$\(uci -q get luci\.main\.lang(?: 2>/dev/null)?\)" = zh_cn \] \|\| exit \d+$',script,re.M)
    if len(matches)!=expected:
        raise SafetyError('F18: изменена структура проверенного сценария v11.')
    return re.sub(r'^\[ "\$\(uci -q get luci\.main\.lang(?: 2>/dev/null)?\)" = zh_cn \] \|\| exit \d+$',
                  LANG_GUARD,script,flags=re.M)


def startup_script(plan, original, screens, files:dict[str,bytes])->bytes:
    """Derive RAM mount sequence entirely from audited v11 trial implementation."""
    pre=trial._preflight_v11(plan,original,screens)
    start=trial._start_script(files,original,screens)
    # The preflight's old 9AC may have another zh_cn test; reject drift.
    pre=_language_adjust(pre,2)
    start=_language_adjust(start,2)
    if pre.count('mount -o bind') or start.count('mount -o bind')!=5:
        raise SafetyError('F18: неверный состав пяти монтирований.')
    # Trim preflight receipt: this script is executed by cron, not a text protocol.
    marker='printf "READY|'+trial.PROTOCOL+'\\n"'
    if pre.splitlines()[-1]!=marker:
        raise SafetyError('F18: неизвестная последовательность v11 preflight.')
    pre='\n'.join(pre.splitlines()[:-1])
    header=[
        '#!/bin/sh',
        '# BE6500 RN02 / MiWiFi 1.0.64 - managed RU/EN v11. No firmware changes.',
        'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
        'export PATH',
        'umask 077',
        '[ "$(id -u)" = 0 ] || exit 0',
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 0',
        '[ "$(stat -c %a:%u:%g '+ROOT+' 2>/dev/null)" = 700:0:0 ] || exit 0',
        '[ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ] || exit 0',
        '[ "$(cat '+ROOT+'/owner 2>/dev/null)" = '+OWNER+' ] || exit 0',
        '[ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 0',
        'mkdir -m 700 /tmp/be65v11_cron_lock 2>/dev/null || exit 0',
        'trap "rmdir /tmp/be65v11_cron_lock 2>/dev/null" 0',
        'trap "exit 0" 1 2 3 15',
        'same_inode() {',
        '  [ -e "$1" ] && [ -e "$2" ] && [ ! -L "$1" ] && [ ! -L "$2" ] || return 1',
        '  a=$(stat -c %d:%i "$1" 2>/dev/null) || return 1',
        '  b=$(stat -c %d:%i "$2" 2>/dev/null) || return 1',
        '  [ -n "$a" ] && [ "$a" = "$b" ]',
        '}',
        # Any existing partial/foreign mount means fail closed, not a retry.
        'mounted=0',
    ]
    for name,dest,src in trial.MOUNTS:
        header += [
            'n=$(awk \'$5=="'+dest+'"{n++} END{print n+0}\' /proc/self/mountinfo) || exit 0',
            'case "$n" in',
            '  0) ;;',
            '  1) mounted=$((mounted+1));;',
            '  *) exit 0;;',
            'esac',
        ]
    header += [
        'if [ "$mounted" -eq 5 ]; then',
        '  [ -d '+trial.ROOT+' ] && [ ! -L '+trial.ROOT+' ] || exit 0',
        '  [ -f '+trial.ROOT+'/owner ] && [ ! -L '+trial.ROOT+'/owner ] || exit 0',
        '  [ "$(cat '+trial.ROOT+'/owner 2>/dev/null)" = '+trial.OWNER+' ] || exit 0',
    ]
    for name,dest,src in trial.MOUNTS:
        header += ['  same_inode '+src+' '+dest+' || exit 0']
    header += ['  exit 0', 'fi', '[ "$mounted" -eq 0 ] || exit 0']
    # Nothing should be created in /tmp unless preflight passes.
    lines=header+[pre,
        '[ ! -e '+trial.ROOT+' ] && [ ! -L '+trial.ROOT+' ] || exit 0',
        '[ -d '+ROOT+'/payload ] && [ ! -L '+ROOT+'/payload ] || exit 0',
    ]
    for key in trial.UPLOAD:
        digest=_sha(files[key]); size=len(files[key])
        src=ROOT+'/payload/'+key+'.bin'
        lines += [
            '[ -f '+src+' ] && [ ! -L '+src+' ] || exit 0',
            '[ "$(stat -c %s:%u:%g:%h '+src+' 2>/dev/null)" = '+str(size)+':0:0:1 ] || exit 0',
            '[ "$(sha256sum '+src+' | cut -d " " -f1)" = '+digest+' ] || exit 0',
        ]
    lines += [
        'mkdir -m 700 '+trial.ROOT+' || exit 0',
        'mkdir -m 700 '+trial.ROOT+'/payload '+trial.ROOT+'/mirror '
        +trial.ROOT+'/mirror/i18n '+trial.ROOT+'/mirror/inc || exit 0',
        "printf '%s' '"+trial.OWNER+"' > "+trial.ROOT+'/owner || exit 0',
    ]
    for key in trial.UPLOAD:
        src=ROOT+'/payload/'+key+'.bin'; dst=trial.ROOT+'/payload/'+key+'.bin'
        lines += ['cp '+src+' '+dst+' || exit 0',
                  '[ "$(sha256sum '+dst+' | cut -d " " -f1)" = '+_sha(files[key])+' ] || exit 0']
    lines += [start]
    content='\n'.join(lines)+'\n'
    if len(content.encode())>70000:
        raise SafetyError('F18: слишком большой сценарий запуска.')
    return content.encode('utf-8')


def _cron_mode_guard(var: str, failure_code: int) -> str:
    """Require a regular root-owned cron file with one link and safe permissions.

    BusyBox `stat -c %a` emits three octal digits for ordinary modes.
    The owner must be able to read it. Group/other must not be able to WRITE.
    Allow safe factory variation (e.g. 400/600/640/644/700/744/755),
    not arbitrary modes, links, symlinks, owners or setuid/sticky bits.
    Keep identical policy in install preflight, activation and uninstall.
    """
    if var not in ('m',) or failure_code not in (15, 19, 20):
        raise ValueError('invalid cron metadata guard request')
    return 'case "$' + var + '" in [4567][0145][0145]:0:0:1) ;; *) exit '+str(failure_code)+';; esac'


def _cron_probe() -> str:
    # No root cron lines or hashes sent back to the PC.
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -f '+CRON+' ] && [ ! -L '+CRON+' ] || exit 12',
        '[ -d /etc/crontabs ] && [ ! -L /etc/crontabs ] || exit 13',
        'm=$(stat -c %a:%u:%g:%h '+CRON+' 2>/dev/null) || exit 14',
        _cron_mode_guard('m',15),
        '[ "$(stat -c %s '+CRON+' 2>/dev/null)" -lt 500000 ] || exit 16',
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 17',
        '[ ! -e '+STAGE+' ] && [ ! -L '+STAGE+' ] || exit 18',
        '[ ! -e '+TMP_CRON+' ] && [ ! -L '+TMP_CRON+' ] || exit 19',
        # Do not overwrite an existing line even if the managed directory is absent.
        'if grep -F -q "'+ROOT+'" '+CRON+'; then exit 20; fi',
        'printf "READY\\n"',
    ])


def _stage_init() -> str:
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d /data ] && [ ! -L /data ] || exit 12',
        '[ ! -e '+STAGE+' ] && [ ! -L '+STAGE+' ] || exit 13',
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 14',
        'umask 077; mkdir -m 700 '+STAGE+' || exit 15',
        'mkdir -m 700 '+STAGE+'/payload || exit 16',
        "printf '%s' '"+OWNER+"' > "+STAGE+'/owner || exit 17',
        'printf "STAGED\\n"',
    ])


def _commit(files:dict[str,bytes], script:bytes) -> str:
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+STAGE+' ] && [ ! -L '+STAGE+' ] || exit 12',
        '[ "$(stat -c %a:%u:%g '+STAGE+')" = 700:0:0 ] || exit 13',
        '[ -f '+STAGE+'/owner ] && [ ! -L '+STAGE+'/owner ] || exit 14',
        '[ "$(cat '+STAGE+'/owner)" = '+OWNER+' ] || exit 15',
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 16',
    ]
    for k in trial.UPLOAD:
        path=STAGE+'/payload/'+k+'.bin'
        lines += ['[ -f '+path+' ] && [ ! -L '+path+' ] && '
                  '[ "$(sha256sum '+path+' | cut -d " " -f1)" = '+_sha(files[k])+' ] || exit 17']
    lines += [
        '[ -f '+STAGE+'/start.sh ] && [ ! -L '+STAGE+'/start.sh ] && '
        '[ "$(sha256sum '+STAGE+'/start.sh | cut -d " " -f1)" = '+_sha(script)+' ] || exit 18',
        'chmod 600 '+STAGE+'/start.sh || exit 19',
        'printf "ENABLED\\n" > '+STAGE+'/enabled || exit 20',
        'mv '+STAGE+' '+ROOT+' || exit 21',
        '[ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 22',
        'printf "COMMITTED\\n"',
    ]
    return '\n'.join(lines)


def _cron_activate() -> str:
    """Preserve old root crontab privately and add *one* line; no exports."""
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 12',
        '[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 13',
        '[ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 14',
        '[ ! -e '+ROOT+'/cron_before ] && [ ! -L '+ROOT+'/cron_before ] || exit 15',
        '[ -f '+CRON+' ] && [ ! -L '+CRON+' ] || exit 16',
        '[ ! -e '+TMP_CRON+' ] && [ ! -L '+TMP_CRON+' ] || exit 17',
        '[ -d /etc/crontabs ] && [ ! -L /etc/crontabs ] || exit 18',
        'm=$(stat -c %a:%u:%g:%h '+CRON+') || exit 18',
        _cron_mode_guard('m',19),
        'if grep -F -q "'+ROOT+'" '+CRON+'; then exit 20; fi',
        'pre=$(sha256sum '+CRON+' | cut -d " " -f1) || exit 21',
        'cp -p '+CRON+' '+ROOT+'/cron_before || exit 22',
        '[ "$(sha256sum '+ROOT+'/cron_before | cut -d " " -f1)" = "$pre" ] || exit 23',
        # Preserve all preexisting content; never export it or replace with guessed tasks.
        '( cat '+CRON+'; printf "\\n%s\\n" "'+LINE+'" ) > '+TMP_CRON+' || exit 24',
        'chmod "${m%%:*}" '+TMP_CRON+' || exit 25',
        'chown 0:0 '+TMP_CRON+' || exit 26',
        '[ "$(sha256sum '+CRON+' | cut -d " " -f1)" = "$pre" ] || exit 27',
        'n=$(grep -F -x -c "'+LINE+'" '+TMP_CRON+') || exit 28',
        '[ "$n" = 1 ] || exit 29',
        'mv '+TMP_CRON+' '+CRON+' || exit 30',
        'touch /etc/crontabs || exit 31',
        '[ "$(grep -F -x -c "'+LINE+'" '+CRON+')" = 1 ] || exit 32',
        'printf "INSTALLED\\n"',
    ]
    return '\n'.join(lines)


def _status_command() -> str:
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        'state=absent',
        'if [ -e '+ROOT+' ] || [ -L '+ROOT+' ]; then',
        '  state=foreign',
        '  if [ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] && [ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ]; then',
        '    if [ "$(cat '+ROOT+'/owner 2>/dev/null)" = '+OWNER+' ]; then state=owned; fi',
        '  fi',
        'fi',
        'printf "directory=%s\\n" "$state"',
        'enabled=absent',
        'if [ "$state" = owned ]; then',
        '  if [ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ]; then enabled=yes',
        '  elif [ -e '+ROOT+'/enabled ] || [ -L '+ROOT+'/enabled ]; then enabled=foreign; fi',
        'fi',
        'printf "enabled=%s\\n" "$enabled"',
        'line=unknown',
        'if [ -f '+CRON+' ] && [ ! -L '+CRON+' ]; then',
        '  n=$(grep -F -x -c "'+LINE+'" '+CRON+' 2>/dev/null) || n=0',
        '  case "$n" in 0) line=absent;; 1) line=present;; *) line=duplicate;; esac',
        'fi',
        'printf "cron_line=%s\\n" "$line"',
        'printf "END|'+PROTOCOL+'\\n"',
    ])


def _parse_status(raw:str)->dict[str,str]:
    keys=('directory','enabled','cron_line')
    allow=({'absent','owned','foreign'},{'absent','yes','foreign'},{'absent','present','duplicate','unknown'})
    if not isinstance(raw,str) or len(raw)>240:
        raise SafetyError('F18: слишком длинный отчёт о состоянии.')
    rows=raw.splitlines()
    if len(rows)!=4 or rows[-1]!='END|'+PROTOCOL:
        raise SafetyError('F18: отчёт неполон.')
    out={}
    for k,a,line in zip(keys,allow,rows):
        if not line.startswith(k+'=') or line[len(k)+1:] not in a:
            raise SafetyError('F18: неизвестный ответ устройства.')
        out[k]=line[len(k)+1:]
    return out


def _read_status(session):
    return _parse_status(_run(session,_status_command(),None,'status',limit=256))


@dataclass(frozen=True)
class Receipt:
    state:str
    status:dict[str,str]
    def text(self,lang='ru'):
        return '\n'.join([
            'BE6500 RN02 / 1.0.64 - managed RU/EN v11 cron installation',
            'protocol='+PROTOCOL,
            'state='+self.state,
            *(k+'='+v for k,v in self.status.items()),
            'factory_firmware_1_0_64_modified=NO',
            'stock_luci_files_overwritten=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'reboot_performed=NO',
            'after_reboot_auto_start=NOT_YET_HARDWARE_VERIFIED',
            'cron_role=DEFERRED_START_ONLY',
            'factory_ui_fallback=EXPECTED_IF_NO_OWN_MOUNTS_NOT_VERIFIED_AFTER_REBOOT',
            'reflash_or_downgrade_required=NO',''])


def inspect(session)->Receipt:
    f=_read_status(session)
    if f['directory']=='owned' and f['enabled']=='yes' and f['cron_line']=='present':
        s='MANAGED_CRON_ENABLED'
    elif f['directory']=='owned' and f['enabled']=='absent' and f['cron_line']=='present':
        s='MANAGED_CRON_DISABLED'
    elif f['directory']=='absent' and f['cron_line']=='absent':
        s='NOT_INSTALLED'
    else:
        s='UNEXPECTED_OR_PARTIAL_STOP'
    return Receipt(s,f)


def install(session,project:str,*,build_startup=None)->Receipt:
    # Require all nine exact preapproved payloads; do not accept arbitrary Lua/scripts.
    payload_bytes,baseline_bytes,digest=f7._local_footprint(project)
    if digest!=f7.APPROVED_V11_DIGEST:
        raise SafetyError('F18: несоответствие утверждённому составу v11.')
    plan,original,screens,files=v11.prepare_project(project)
    if v11.Receipt(files).digest!=f7.APPROVED_V11_DIGEST:
        raise SafetyError('F18: ZIP изменился между проверками, установка запрещена.')
    script=(build_startup(plan,original,screens,files) if build_startup is not None
            else startup_script(plan,original,screens,files))
    # Validate script bounds and POSIX compatibility locally before accessing router.
    if len(script)>70000 or b'\x00' in script:
        raise SafetyError('F18: недопустимый сценарий автозапуска.')
    # Preserved full F13 preflight chain (F12/F11/F10/F9 etc) on live router.
    f=f13.inspect(session)
    if f13.classify(f.facts)!='DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE':
        raise SafetyError('F18: состояние штатного cron не соответствует RN02.')
    live=state11.inspect(session)
    f7._validate_live_state(live)
    disk=f7.inspect(session,project)
    need_kib=(2*payload_bytes+baseline_bytes+f7.JOURNAL_ALLOWANCE+f7.SAFETY_RESERVE+1023)//1024
    if disk.free_kib is None or disk.free_kib<need_kib:
        raise SafetyError('F18: недостаточно подтверждённого запаса места в /data.')
    _run(session,_cron_probe(),'READY\n','cron_preflight')
    _run(session,_stage_init(),'STAGED\n','create_own_directory')
    for key in trial.UPLOAD:
        _stream(session,STAGE+'/payload/'+key+'.bin',files[key],key)
    _stream(session,STAGE+'/start.sh',script,'start_script')
    _run(session,_commit(files,script),'COMMITTED\n','commit_payload')
    # Last operation: amend root's existing crontab, making the entry live.
    _run(session,_cron_activate(),'INSTALLED\n','add_one_cron_entry')
    status=_read_status(session)
    if status!={'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('F18: установка не подтверждена. Не повторять вслепую.')
    return Receipt('INSTALLED_ENABLED_REBOOT_NOT_TESTED',status)


def disable(session)->Receipt:
    status=_read_status(session)
    if status!={'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('F18: неизвестное состояние установки; отключение заблокировано.')
    script='\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 12',
        '[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 13',
        '[ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 14',
        '[ ! -e '+ROOT+'/disabled ] && [ ! -L '+ROOT+'/disabled ] || exit 15',
        '[ "$(grep -F -x -c "'+LINE+'" '+CRON+' 2>/dev/null)" = 1 ] || exit 16',
        'mv '+ROOT+'/enabled '+ROOT+'/disabled || exit 17',
        '[ ! -e '+ROOT+'/enabled ] || exit 18',
        'printf "DISABLED\\n"',
    ])
    _run(session,script,'DISABLED\n','disable_autostart')
    state=_read_status(session)
    if state!={'directory':'owned','enabled':'absent','cron_line':'present'}:
        raise SafetyError('F18: выключение требует проверки состояния.')
    return Receipt('AUTOSTART_DISABLED_ACTIVE_RAM_MOUNTS_UNCHANGED',state)


def enable(session)->Receipt:
    status=_read_status(session)
    if status!={'directory':'owned','enabled':'absent','cron_line':'present'}:
        raise SafetyError('F18: неизвестное состояние установки; включение заблокировано.')
    script='\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 12',
        '[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+OWNER+' ] || exit 13',
        '[ ! -e '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 14',
        '[ -f '+ROOT+'/disabled ] && [ ! -L '+ROOT+'/disabled ] || exit 15',
        '[ "$(grep -F -x -c "'+LINE+'" '+CRON+' 2>/dev/null)" = 1 ] || exit 16',
        'mv '+ROOT+'/disabled '+ROOT+'/enabled || exit 17',
        '[ -f '+ROOT+'/enabled ] && [ ! -L '+ROOT+'/enabled ] || exit 18',
        'printf "ENABLED\\n"',
    ])
    _run(session,script,'ENABLED\n','enable_autostart')
    state=_read_status(session)
    if state!={'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('F18: включение требует проверки состояния.')
    return Receipt('AUTOSTART_REENABLED_REBOOT_NOT_TESTED',state)
