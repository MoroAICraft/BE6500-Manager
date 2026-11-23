"""F19: one-time, owner-approved repair of F18 managed startup on RN02 1.0.64.

The old F18 script pins the *whole* mutable /etc/config/luci to its
pre-language-switch SHA. That rejects a legitimate post-reboot ru/en choice.
Patch ONLY this erroneous SHA gate in the owned /data start.sh, while retaining
all factory-template SHA guards, immutable firewall guard, model and owner
checks. No stock path, cron line, firewall, SSH or firmware is changed.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import time

from .core import SafetyError
from . import ruen_v11_persistent_f18 as f18
from . import ruen_v11_trial as trial
from . import ruen_v11_rebase as v11
from . import ruen_v11_state_probe as state11
from . import ruen_v11_persistent_review_f7 as f7

PROTOCOL = 'BE6500_RUEN_V11_MANAGED_BOOT_REPAIR_F19'
STAGING = f18.ROOT + '/start.f19.pending'
BACKUP = f18.ROOT + '/start.f18.original'


def repaired_script(plan, original, screens, files):
    previous = f18.startup_script(plan, original, screens, files)
    old = ('[ "$(hh /etc/config/luci)" = '+plan.luci_sha+' ] || exit 24').encode()
    # Keep all other F18 checks untouched, including allowed UCI locales,
    # clean UCI state, stock template digests, protected firewall SSH fields.
    replacement = (b'[ -f /etc/config/luci ] && [ ! -L /etc/config/luci ] || exit 24\n'
                   b'[ "$(stat -c %u:%g:%h /etc/config/luci 2>/dev/null)" = 0:0:1 ] || exit 24')
    if previous.count(old) != 1:
        raise SafetyError('F19: структура проверенного сценария F18 изменилась; отказ.')
    changed = previous.replace(old, replacement, 1)
    if changed.count(b'mount -o bind') != 5 or changed.count(b'/etc/config/firewall') < 1:
        raise SafetyError('F19: нарушение защиты исходного сценария.')
    if b'case "$(uci -q get luci.main.lang' not in changed:
        raise SafetyError('F19: не обнаружена проверка разрешённых языков.')
    if len(changed) > 70000:
        raise SafetyError('F19: сценарий превышает лимит.')
    return previous, changed


def _sha(raw): return hashlib.sha256(raw).hexdigest()


def _condition(session, command, step):
    return f18._run(session, command + '\nprintf "OK\\n"', 'OK\n', step)


def _preflight(session, old_hash, new_hash):
    c = '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+f18.ROOT+' ] && [ ! -L '+f18.ROOT+' ] || exit 12',
        '[ "$(stat -c %a:%u:%g '+f18.ROOT+' 2>/dev/null)" = 700:0:0 ] || exit 13',
        '[ -f '+f18.ROOT+'/owner ] && [ ! -L '+f18.ROOT+'/owner ] || exit 14',
        '[ "$(cat '+f18.ROOT+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 15',
        '[ -f '+f18.ROOT+'/enabled ] && [ ! -L '+f18.ROOT+'/enabled ] || exit 16',
        '[ -f '+f18.ROOT+'/start.sh ] && [ ! -L '+f18.ROOT+'/start.sh ] || exit 17',
        '[ "$(stat -c %a:%u:%g:%h '+f18.ROOT+'/start.sh 2>/dev/null)" = 600:0:0:1 ] || exit 18',
        '[ "$(sha256sum '+f18.ROOT+'/start.sh | cut -d " " -f1)" = '+old_hash+' ] || exit 19',
        '[ ! -e '+STAGING+' ] && [ ! -L '+STAGING+' ] || exit 20',
        '[ ! -e '+BACKUP+' ] && [ ! -L '+BACKUP+' ] || exit 21',
        '[ "$(grep -F -x -c "'+f18.LINE+'" '+f18.CRON+' 2>/dev/null)" = 1 ] || exit 22',
        '[ -f /etc/config/luci ] && [ ! -L /etc/config/luci ] || exit 23',
        'lang=$(uci -q get luci.main.lang 2>/dev/null) || exit 24',
        'case "$lang" in zh_cn|ru|en) ;; *) exit 25;; esac',
        # This only tests a directory of the owned operation; no flash writes.
        '[ ! -e '+trial.ROOT+' ] && [ ! -L '+trial.ROOT+' ] || exit 26',
    ])
    _condition(session,c,'f19_preflight')


def _stream(session, raw):
    """Authenticated SSH stdin stream to a unique new file in OWNED /data."""
    if not raw or len(raw) > 70000: raise SafetyError('F19: недопустимый размер скрипта.')
    cmd = ('[ -d '+f18.ROOT+' ] && [ ! -L '+f18.ROOT+' ] && '
           '[ "$(stat -c %a:%u:%g '+f18.ROOT+')" = 700:0:0 ] && '
           '[ "$(cat '+f18.ROOT+'/owner)" = '+f18.OWNER+' ] && '
           '[ ! -e '+STAGING+' ] && [ ! -L '+STAGING+' ] && '
           'umask 077 && cat > '+STAGING)
    ch = None
    try:
        t=session.transport
        if t is None or not t.is_authenticated(): raise ValueError('no authenticated SSH')
        ch=t.open_session(timeout=10)
        ch.settimeout(30)
        ch.exec_command(cmd)
        for i in range(0,len(raw),4096): ch.sendall(raw[i:i+4096])
        ch.shutdown_write()
        deadline=time.monotonic()+60
        while not ch.exit_status_ready():
            if time.monotonic() >= deadline: raise ValueError('SSH timeout')
            time.sleep(.05)
        if ch.recv_exit_status()!=0 or ch.recv_ready() or ch.recv_stderr_ready():
            raise ValueError('upload unsuccessful')
    except Exception:
        raise SafetyError('F19: передача исправления прервана. НЕ повторяйте операцию без проверки.') from None
    finally:
        if ch is not None: ch.close()
    _condition(session,
        '[ -f '+STAGING+' ] && [ ! -L '+STAGING+' ] && '
        '[ "$(stat -c %s:%u:%g:%h '+STAGING+')" = '+str(len(raw))+':0:0:1 ] && '
        '[ "$(sha256sum '+STAGING+' | cut -d " " -f1)" = '+_sha(raw)+' ]',
        'f19_verify_staged')


def _commit(session, old_hash, new_hash):
    # Guard before *each* write, preserve original backup, only replace own start.sh.
    s='\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ "$(cat '+f18.ROOT+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 12',
        '[ -f '+f18.ROOT+'/enabled ] && [ ! -L '+f18.ROOT+'/enabled ] || exit 13',
        '[ -f '+f18.ROOT+'/start.sh ] && [ ! -L '+f18.ROOT+'/start.sh ] || exit 14',
        '[ "$(sha256sum '+f18.ROOT+'/start.sh | cut -d " " -f1)" = '+old_hash+' ] || exit 15',
        '[ -f '+STAGING+' ] && [ ! -L '+STAGING+' ] || exit 16',
        '[ "$(sha256sum '+STAGING+' | cut -d " " -f1)" = '+new_hash+' ] || exit 17',
        '[ ! -e '+BACKUP+' ] && [ ! -L '+BACKUP+' ] || exit 18',
        '[ "$(grep -F -x -c "'+f18.LINE+'" '+f18.CRON+' 2>/dev/null)" = 1 ] || exit 19',
        'cp -p '+f18.ROOT+'/start.sh '+BACKUP+' || exit 20',
        '[ "$(sha256sum '+BACKUP+' | cut -d " " -f1)" = '+old_hash+' ] || exit 21',
        'chmod 600 '+STAGING+' || exit 22',
        '[ "$(stat -c %a:%u:%g '+STAGING+')" = 600:0:0 ] || exit 23',
        '[ "$(sha256sum '+f18.ROOT+'/start.sh | cut -d " " -f1)" = '+old_hash+' ] || exit 24',
        'mv '+STAGING+' '+f18.ROOT+'/start.sh || exit 25',
        '[ "$(sha256sum '+f18.ROOT+'/start.sh | cut -d " " -f1)" = '+new_hash+' ] || exit 26',
    ])
    _condition(session,s,'f19_commit_atomic')


@dataclass(frozen=True)
class Receipt:
    state: str
    run_result: str
    def text(self,lang='ru'):
        return '\n'.join([
            'BE6500 RN02 / MiWiFi 1.0.64 - F19 managed RU/EN boot repair',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'manual_start='+self.run_result,
            'old_script_backup=OWNED_DATA_ONLY',
            'cron_line_modified=NO',
            'stock_luci_files_overwritten=NO',
            'luci_config_modified=NO',
            'firewall_modified=NO',
            'ssh_root_modified=NO',
            'firmware_modified=NO',
            'router_reboot=NO',
            'post_reboot_proven=NO',
            'next_action='+('CHECK_RU_EN_UI_WITHOUT_REBOOT' if self.state=='F19_MANUAL_RESTORE_FIVE_MOUNTS' else 'STOP_AND_SEND_RECEIPT'),
            '' ])


def repair_and_start(session,project):
    # The strict private bundle must match EXACTLY the same payload as F18.
    plan, originals, screens, files=v11.prepare_project(project)
    if v11.Receipt(files).digest != f7.APPROVED_V11_DIGEST:
        raise SafetyError('F19: приватный проект RU/EN не совпадает с F18.')
    old,new=repaired_script(plan,originals,screens,files)
    installed=f18._read_status(session)
    if installed!={'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('F19: F18 не включён или его состояние отличается. Запись запрещена.')
    live=state11.inspect(session).flags
    if (live['owner']!='absent' or live['other_luci_mounts']!='no' or
       live['required_tools']!='yes' or any(live['mount_'+k]!='none' for k,_,_ in trial.MOUNTS)):
        raise SafetyError('F19: найдены текущие или неизвестные RAM-монтирования; исправление не выполняем.')
    _preflight(session,_sha(old),_sha(new))
    _stream(session,new)
    _commit(session,_sha(old),_sha(new))
    # Manual run is deliberately separate from cron. Never trust its exit 0
    # alone: the script can intentionally exit 0 for fail-closed conditions.
    try:
        rc,out,err=session.run('/bin/sh '+f18.ROOT+'/start.sh',timeout=120,limit=256)
        result='EXIT_'+str(rc if isinstance(rc,int) and 0<=rc<=255 else 'UNKNOWN')
    except Exception:
        return Receipt('F19_SCRIPT_REPAIRED_RUNTIME_UNCERTAIN','SSH_UNKNOWN')
    try:
        now=state11.inspect(session).flags
    except Exception:
        return Receipt('F19_SCRIPT_REPAIRED_RUNTIME_UNCERTAIN',result)
    if now['owner']=='ours' and all(now['mount_'+k]=='ours' for k,_,_ in trial.MOUNTS) and now['other_luci_mounts']=='no':
        return Receipt('F19_MANUAL_RESTORE_FIVE_MOUNTS',result)
    return Receipt('F19_SCRIPT_REPAIRED_MOUNTS_NOT_ACTIVE',result)
