"""9X-A: single-file protected-storage persistence probe (not cron scheduling).

The only router write is one new, randomly named 0600 marker immediately
under /data/etc and later its exact verified deletion. No existing file,
cron, SSH, fw3, or UCI setting is touched. A manual reboot is required to
establish actual persistence. The PC journal is private and fail-closed.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets

from .core import SafetyError
from .router_xmir_secure_aliases import inspect_secure_aliases
from .ssh_client import config_dir

PROTOCOL='XMIR_SECURE_MARKER_9X_A'
NAME='be6500_9x_a_state.json'
TOKEN=re.compile(r'[0-9a-f]{24}\Z')
HEX=re.compile(r'[0-9a-f]{64}\Z')
BOOT=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')


def _path(token):
    if not isinstance(token,str) or not TOKEN.fullmatch(token):
        raise SafetyError('9X-A: недопустимый идентификатор.')
    return '/data/etc/.be6500_9x_a_'+token


def _digest(token):
    return hashlib.sha256(('BE6500-9X-A|'+token+'\n').encode('ascii')).hexdigest()


def allowed(b):
    try:
        alias=dict(b.states);secure=dict(b.baseline.states);boot=dict(b.baseline.baseline.states)
        return (all(alias[k]=='ok' for k in ('src_cron','data_cron','live_cron','src_config','data_config','live_config'))
                and all(alias[k]=='same' for k in ('src_data_cron','data_live_cron','src_live_cron','src_data_config','data_live_config','src_live_config'))
                and all(secure[k]=='yes' for k in ('secure_preinit_stock','secure_mount_chain','secure_mapper_name','volume_regular_on_data','volume_loop_backing'))
                and all(boot[k]=='yes' for k in ('preinit_conf','preinit_bind','cron_init','busybox','cron_boot_link','cron_binary_link','directory_identity','root_schedule_metadata','cron_process'))
                and boot['persistent_crontabs']=='no')
    except (KeyError,TypeError,AttributeError):
        return False


def journal_path():
    return config_dir()/NAME


def _read_state():
    p=journal_path()
    if p.is_symlink():raise SafetyError('9X-A: небезопасный журнал на ПК.')
    if not p.exists():return None
    try:
        if p.stat().st_size>2048:raise ValueError()
        data=json.loads(p.read_text(encoding='utf8'))
        if (set(data)!={'protocol','token','ip','boot','sha','phase'} or data['protocol']!=PROTOCOL
                or not TOKEN.fullmatch(data['token']) or not BOOT.fullmatch(data['boot'])
                or not HEX.fullmatch(data['sha']) or data['sha']!=_digest(data['token'])
                or not isinstance(data['ip'],str) or data['phase'] not in ('intent','pending')):raise ValueError()
        return data
    except (OSError,ValueError,TypeError):
        raise SafetyError('9X-A: локальный журнал не прошёл проверку. Никакой повторной записи.') from None


def _write_state(state):
    p=journal_path();p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists() or p.is_symlink():
        raise SafetyError('9X-A: уже есть незавершённое испытание на ПК.')
    tmp=p.with_name(p.name+'.tmp')
    if tmp.exists() or tmp.is_symlink():raise SafetyError('9X-A: временный журнал уже существует.')
    try:
        with tmp.open('x',encoding='utf8') as f:
            if os.name=='posix':os.chmod(tmp,0o600)
            json.dump(state,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        try:tmp.unlink(missing_ok=True)
        except OSError:pass


def _update_state(state):
    p=journal_path()
    if p.is_symlink() or not p.is_file():raise SafetyError('9X-A: журнал изменён.')
    t=p.with_name(p.name+'.new')
    if t.exists() or t.is_symlink():raise SafetyError('9X-A: присутствует посторонний временный файл.')
    try:
        with t.open('x',encoding='utf8') as f:
            if os.name=='posix':os.chmod(t,0o600)
            json.dump(state,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(t,p)
    finally:
        try:t.unlink(missing_ok=True)
        except OSError:pass


def _boot_id_cmd():
    return '''[ "$(id -u)" = 0 ] || exit 11
[ -f /proc/sys/kernel/random/boot_id ] && [ ! -L /proc/sys/kernel/random/boot_id ] || exit 12
IFS= read -r b < /proc/sys/kernel/random/boot_id || exit 13
printf 'BOOT|%s\\n' "$b"
'''


def _read_boot(session):
    try:rc,out,err=session.run(_boot_id_cmd(),timeout=12,limit=100)
    except Exception:raise SafetyError('9X-A: не удалось прочитать идентификатор загрузки.') from None
    if rc!=0 or err.strip() or not out.startswith('BOOT|') or not BOOT.fullmatch(out.strip()[5:]):
        raise SafetyError('9X-A: идентификатор загрузки не подтверждён.')
    return out.strip()[5:]


def _check_cmd(token):
    p=_path(token);want=_digest(token)
    return ('''[ "$(id -u)" = 0 ] || exit 11
[ -d /data/etc ] && [ ! -L /data/etc ] || exit 12
p='__P__'
if [ ! -e "$p" ] && [ ! -L "$p" ]; then printf 'MARKER|absent\\n'; exit 0; fi
[ -f "$p" ] && [ ! -L "$p" ] || exit 13
s=$(stat -c '%a:%u:%g:%s:%h' "$p" 2>/dev/null) || exit 14
h=$(sha256sum "$p" 2>/dev/null) || exit 15
s2=$(stat -c '%a:%u:%g:%s:%h' "$p" 2>/dev/null) || exit 16
[ "$s" = "$s2" ] || exit 17
if [ "$s" = '600:0:0:37:1' ] && [ "${h%% *}" = '__SHA__' ]; then printf 'MARKER|exact\\n'; else printf 'MARKER|conflict\\n'; fi
'''.replace('__P__',p).replace('__SHA__',want))


def _marker_status(session,token):
    try:rc,out,err=session.run(_check_cmd(token),timeout=12,limit=64)
    except Exception:raise SafetyError('9X-A: неопределённое состояние контрольного файла.') from None
    if rc!=0 or err.strip() or out.strip() not in ('MARKER|exact','MARKER|absent','MARKER|conflict'):
        raise SafetyError('9X-A: контрольное чтение не завершено.')
    return out.strip()[7:]


def _create_cmd(token):
    p=_path(token);a='BE6500-9X-A|'+token+'\n'
    return '''[ "$(id -u)" = 0 ] || exit 11
[ -d /data/etc ] && [ ! -L /data/etc ] && [ -w /data/etc ] || exit 12
umask 077
set -C
p='__P__'
[ ! -e "$p" ] && [ ! -L "$p" ] || exit 13
printf '__DATA__' > "$p" || exit 14
sync || exit 19
printf 'CREATED\\n'
'''.replace('__P__',p).replace('__DATA__',a.replace('\n','\\n'))


def _delete_cmd(token):
    p=_path(token);want=_digest(token)
    return '''[ "$(id -u)" = 0 ] || exit 11
p='__P__'
[ -f "$p" ] && [ ! -L "$p" ] || exit 12
s=$(stat -c '%a:%u:%g:%s:%h' "$p" 2>/dev/null) || exit 13
h=$(sha256sum "$p" 2>/dev/null) || exit 14
[ "$s" = '600:0:0:37:1' ] && [ "${h%% *}" = '__SHA__' ] || exit 15
s2=$(stat -c '%a:%u:%g:%s:%h' "$p" 2>/dev/null) || exit 15
h2=$(sha256sum "$p" 2>/dev/null) || exit 15
[ "$s" = "$s2" ] && [ "${h2%% *}" = '__SHA__' ] && [ ! -L "$p" ] || exit 15
rm "$p" || exit 16
sync || exit 18
[ ! -e "$p" ] && [ ! -L "$p" ] || exit 17
printf 'DELETED\\n'
'''.replace('__P__',p).replace('__SHA__',want)


def _one(session,cmd,expected):
    try:rc,out,err=session.run(cmd,timeout=30,limit=128)
    except Exception:raise SafetyError('9X-A: исход записи неопределён. Не повторяйте действие.') from None
    if rc!=0 or err.strip() or out.strip()!=expected:
        raise SafetyError('9X-A: команда не подтверждена. Не повторяйте действие.')


@dataclass(frozen=True)
class MarkerReport:
    status:str
    def text(self,lang='ru'):
        return '\n'.join([
            'BE6500 RN02 / 1.0.64 — 9X-A SECURE STORAGE',
            'protocol='+PROTOCOL,
            'trial='+self.status,
            'persistent_cron_schedule_modified=NO',
            'cron_job_execution=NOT_TESTED',
            'independent_recovery=NOT_PROVEN',
            'xmir_modified=NO','firewall_modified=NO','ssh_modified=NO',
            'private_file_contents_exported=NO',
            'cleanup_authorized=NO','rollback_ready=NO',''])


def run_marker(session,verified_web=None,*, cancel=False):
    # Always revalidate the known device before either create or delete.
    check=inspect_secure_aliases(session,verified_web=verified_web)
    if not allowed(check):raise SafetyError('9X-A: схема 9W изменилась; действия запрещены.')
    state=_read_state()
    ip=session.ip
    if state is not None and state['ip']!=ip:
        raise SafetyError('9X-A: локальный журнал относится к другому адресу устройства.')
    boot=_read_boot(session)
    if state is None and cancel:
        return MarkerReport('NO_ACTIVE_MARKER')
    if state is None:
        token=secrets.token_hex(12)
        state=dict(protocol=PROTOCOL,token=token,ip=ip,boot=boot,sha=_digest(token),phase='intent')
        # Durable local intent first, no duplicated operations after uncertainty.
        _write_state(state)
        if _marker_status(session,token)!='absent':
            raise SafetyError('9X-A: имя уже занято; ничего не записано.')
        _one(session,_create_cmd(token),'CREATED')
        if _marker_status(session,token)!='exact':
            raise SafetyError('9X-A: запись не подтверждена; сохранён локальный журнал.')
        state['phase']='pending';_update_state(state)
        return MarkerReport('CREATED_REBOOT_REQUIRED')
    observed=_marker_status(session,state['token'])
    if state['phase']=='intent' and observed=='absent':
        if cancel and state['boot']!=boot and _marker_status(session,state['token'])=='absent':
            p=journal_path()
            if p.is_symlink() or _read_state()!=state:raise SafetyError('9X-A: журнал изменён.')
            p.unlink()
            return MarkerReport('INCOMPLETE_ATTEMPT_CLEARED_AFTER_REBOOT')
        raise SafetyError('9X-A: попытка не была завершена. Самостоятельный повтор запрещён.')
    if observed!='exact':
        raise SafetyError('9X-A: собственный маркер не совпал. Удаление запрещено.')
    if state['boot']==boot and not cancel:
        return MarkerReport('MARKER_EXISTS_NO_REBOOT_YET')
    # Different kernel boot ID AND exact same marker in same protected path.
    _one(session,_delete_cmd(state['token']),'DELETED')
    if _marker_status(session,state['token'])!='absent':
        raise SafetyError('9X-A: удаление ещё не подтверждено; журнал сохранён.')
    # Do not remove local journal if conflicting/symlink. It is not secret.
    p=journal_path()
    if p.is_symlink() or _read_state()!=state:
        raise SafetyError('9X-A: журнал изменён во время завершения.')
    p.unlink()
    return MarkerReport('CANCELLED_AND_REMOVED' if cancel else 'PERSISTED_AFTER_REBOOT_AND_REMOVED')
