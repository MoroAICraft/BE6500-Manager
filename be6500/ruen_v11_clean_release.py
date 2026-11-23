"""Managed RU/EN v11 installation and guarded removal on RN02 MiWiFi 1.0.64.

This release uses the validated F19 startup script FOR NEW INSTALLATIONS.
Removal never writes stock LuCI, firmware, firewall or SSH. It requires zh_cn
already selected through the router's own web UI. All remote writes are fixed,
explicitly owned paths. Failure is reported as uncertain; no automatic retry.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_persistent_f18 as f18
from . import ruen_v11_boot_repair_f19 as f19
from . import ruen_v11_state_probe as state11
from . import ruen_v11_ram_cleanup as ram_cleanup
from . import ruen_v11_trial as trial
from . import ruen_factory_languages as factory

PROTOCOL='BE6500_RUEN_V11_FULL_CLEAN_0_1_39_80'


def _corrected(plan, originals, screens, files):
    return f19.repaired_script(plan, originals, screens, files)[1]


def install(session, project):
    before=f18._read_status(session)
    if before != {'directory':'absent','enabled':'absent','cron_line':'absent'}:
        raise SafetyError('RU/EN: уже установлена или обнаружены остатки. Новая установка остановлена.')
    result=f18.install(session,project,build_startup=_corrected)
    if result.status != {'directory':'owned','enabled':'yes','cron_line':'present'}:
        raise SafetyError('RU/EN: после установки состояние не подтверждено. НЕ повторять установку.')
    # Trigger the newly installed F19-fixed startup without requiring a reboot.
    try:
        rc,out,err=session.run('/bin/sh '+f18.ROOT+'/start.sh',timeout=120,limit=256)
    except Exception:
        return Receipt('INSTALLED_START_UNCERTAIN','yes','unknown')
    try:
        now=state11.inspect(session).flags
    except Exception:
        return Receipt('INSTALLED_START_UNCERTAIN','yes','unknown')
    if (rc==0 and not err.strip() and now['owner']=='ours' and
        now['other_luci_mounts']=='no' and
        all(now['mount_'+name]=='ours' for name,_,_ in trial.MOUNTS)):
        return Receipt('INSTALLED_F19_AND_FIVE_MOUNTS_ACTIVE','yes','five')
    return Receipt('INSTALLED_BUT_MOUNTS_NOT_VERIFIED','yes','unknown')


def _mount_mode(live):
    """Classify five inode-verified F19 mounts; do not mistake shared path names
    for foreign mounts. All uncertain and mixed states fail closed.
    """
    if live['tmpfs']!='yes' or live['other_luci_mounts']!='no' or live['required_tools']!='yes':
        raise SafetyError('Удаление остановлено: не подтверждена безопасная структура RAM или LuCI. Никаких изменений.')
    mounts=[live['mount_'+name] for name,_,_ in trial.MOUNTS]
    if all(x=='ours' for x in mounts) and live['owner']=='ours':
        # The old 9AC path names overlap our legitimate i18n/inc mounts.
        # The source inode identity, not the path label, proves ownership.
        return 'OWN_FIVE'
    if all(x=='none' for x in mounts) and live['owner'] in ('ours','absent') and live['shared_9ac_mountpoints']=='no':
        return 'NONE'
    raise SafetyError('Удаление остановлено: одно или несколько монтирований имеют неизвестного владельца. '
                      'Изменения не выполнялись; проверьте состояние роутера.')


def plan_removal(session):
    """Completely read-only classification. Repeated calls remain safe.

    Do not classify an uncertain SSH response or unknown cron line as absence.
    """
    status=f18._read_status(session)
    live=state11.inspect(session).flags
    mode=_mount_mode(live)
    expected={'directory':'absent','enabled':'absent','cron_line':'absent'}
    if status==expected:
        if mode=='NONE' and live['owner']=='absent':return 'ABSENT'
        if mode=='OWN_FIVE':return 'REBOOT_PENDING'
        if mode=='NONE' and live['owner']=='ours':
            raise SafetyError('Осталась собственная RAM-папка после удаления. Файлы не трогаем; '
                              'перезагрузите роутер для очистки временной памяти.')
    if status['directory']!='owned' or status['enabled']=='foreign' or status['cron_line'] in ('unknown','duplicate'):
        raise SafetyError('Удаление остановлено: нет подтверждения, что файлы и cron принадлежат Manager.')
    if status['enabled']=='yes' and status['cron_line']!='present':
        # Before cron activation a failed first installation can leave our
        # committed /data payload with enabled, but no cron line.
        # Treat as a resumable partial installation, not proof of success.
        if status['cron_line']!='absent':
            raise SafetyError('Автозапуск и расписание не согласованы. Удаление остановлено.')
    if status['cron_line'] not in ('present','absent'):
        raise SafetyError('Расписание cron не подтверждено. Удаление остановлено.')
    if live['language']!='zh_cn':
        raise SafetyError('СНАЧАЛА ПЕРЕКЛЮЧИТЕ ВЕБ-ИНТЕРФЕЙС НА КИТАЙСКИЙ 中文, '
                          'затем повторите удаление. Ничего не изменено.')
    factory.removal_precheck(session)
    return 'READY'


def _cron_remove_command():
    """Remove only the exact managed cron line, preserve every other job."""
    line=f18.LINE; root=f18.ROOT; cron=f18.CRON; tmp=f18.TMP_CRON
    # The literal has no shell specials, except '*' inside quoted string.
    assert "'" not in line and '"' not in line and '\n' not in line
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+root+' ] && [ ! -L '+root+' ] || exit 12',
        '[ "$(stat -c %a:%u:%g '+root+' 2>/dev/null)" = 700:0:0 ] || exit 13',
        '[ -f '+root+'/owner ] && [ ! -L '+root+'/owner ] || exit 14',
        '[ "$(cat '+root+'/owner)" = '+f18.OWNER+' ] || exit 15',
        '[ ! -e '+root+'/enabled ] && [ ! -L '+root+'/enabled ] || exit 16',
        '[ -f '+root+'/disabled ] && [ ! -L '+root+'/disabled ] || exit 17',
        '[ -f '+cron+' ] && [ ! -L '+cron+' ] || exit 18',
        'm=$(stat -c %a:%u:%g:%h '+cron+') || exit 19',
        'case "$m" in 600:0:0:1|640:0:0:1|644:0:0:1) ;; *) exit 20;; esac',
        '[ ! -e '+tmp+' ] && [ ! -L '+tmp+' ] || exit 21',
        '[ "$(grep -F -x -c "'+line+'" '+cron+' 2>/dev/null)" = 1 ] || exit 22',
        'before=$(sha256sum '+cron+' | cut -d " " -f1) || exit 23',
        # BusyBox awk compares exact text, cannot remove any other cron tasks.
        'awk -v target="'+line+'" \'$0 != target {print}\' '+cron+' > '+tmp+' || exit 24',
        'chmod "${m%%:*}" '+tmp+' && chown 0:0 '+tmp+' || exit 25',
        '[ "$(sha256sum '+cron+' | cut -d " " -f1)" = "$before" ] || exit 26',
        'if grep -F -q "'+root+'" '+tmp+'; then exit 27; fi',
        '[ "$(grep -F -x -c "'+line+'" '+tmp+' 2>/dev/null || true)" = 0 ] || exit 28',
        'mv '+tmp+' '+cron+' || exit 29',
        'touch /etc/crontabs || exit 30',
        'if grep -F -q "'+root+'" '+cron+'; then exit 31; fi',
        'printf "CRON_REMOVED\\n"',
    ])


def _unmount_command():
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 12',
        'same_inode() {',
        '  [ -e "$1" ] && [ -e "$2" ] && [ ! -L "$1" ] && [ ! -L "$2" ] || return 1',
        '  a=$(stat -c %d:%i "$1" 2>/dev/null) || return 1',
        '  b=$(stat -c %d:%i "$2" 2>/dev/null) || return 1',
        '  [ -n "$a" ] && [ "$a" = "$b" ]',
        '}',
        *trial._own_mounts_guard(),
        *trial._unmount_reverse(),
        'printf "UNMOUNTED\\n"',
    ])


def _erase_owned_data_command():
    r=f18.ROOT
    nine=[r+'/payload/'+name+'.bin' for name in trial.UPLOAD]
    known={r+'/owner',r+'/disabled',r+'/start.sh',r+'/start.f18.original',r+'/cron_before',r+'/payload',r+'/luci_added'}
    allowed='|'.join(sorted(known))
    cmd=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d /data ] && [ ! -L /data ] || exit 12',
        '[ -d '+r+' ] && [ ! -L '+r+' ] || exit 13',
        '[ "$(stat -c %a:%u:%g '+r+' 2>/dev/null)" = 700:0:0 ] || exit 14',
        '[ -f '+r+'/owner ] && [ ! -L '+r+'/owner ] || exit 15',
        '[ "$(stat -c %a:%u:%g:%h '+r+'/owner 2>/dev/null)" = 600:0:0:1 ] || exit 16',
        '[ "$(cat '+r+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 17',
        '[ -f '+r+'/disabled ] && [ ! -L '+r+'/disabled ] || exit 18',
        '[ ! -e '+r+'/enabled ] && [ ! -L '+r+'/enabled ] || exit 19',
        '[ -d '+r+'/payload ] && [ ! -L '+r+'/payload ] || exit 20',
        '[ "$(stat -c %a:%u:%g '+r+'/payload 2>/dev/null)" = 700:0:0 ] || exit 21',
        '[ ! -e '+f18.STAGE+' ] && [ ! -L '+f18.STAGE+' ] || exit 22',
        '[ -f '+f18.CRON+' ] && [ ! -L '+f18.CRON+' ] || exit 22',
        'if grep -F -q "'+r+'" '+f18.CRON+'; then exit 23; fi',
        'awk \'$5=="'+r+'" || index($5,"'+r+'/\")==1 {bad++} END{exit(bad!=0)}\' /proc/self/mountinfo || exit 24',
        'for x in '+r+'/* '+r+'/.[!.]* '+r+'/..?*; do',
        '  [ -e "$x" ] || [ -L "$x" ] || continue',
        '  case "$x" in '+allowed+') ;; *) exit 25;; esac',
        '  [ ! -L "$x" ] || exit 26',
        'done',
        'for x in '+r+'/payload/* '+r+'/payload/.[!.]* '+r+'/payload/..?*; do',
        '  [ -e "$x" ] || [ -L "$x" ] || continue',
        '  case "$x" in '+ '|'.join(nine)+') ;; *) exit 27;; esac',
        '  [ -f "$x" ] && [ ! -L "$x" ] || exit 28',
        '  meta=$(stat -c %u:%g:%h "$x" 2>/dev/null) || exit 29',
        '  [ "$meta" = 0:0:1 ] || exit 30',
        'done',
    ]
    for x in [r+'/start.sh',r+'/cron_before',r+'/disabled']:
        cmd.append('[ -f '+x+' ] && [ ! -L '+x+' ] && [ "$(stat -c %u:%g:%h '+x+' 2>/dev/null)" = 0:0:1 ] || exit 31')
    x=r+'/luci_added'
    cmd += [
        'if [ -e '+x+' ] || [ -L '+x+' ]; then',
        '  [ -f '+x+' ] && [ ! -L '+x+' ] && [ "$(stat -c %a:%u:%g:%h '+x+' 2>/dev/null)" = 600:0:0:1 ] || exit 32',
        '  case "$(cat '+x+' 2>/dev/null)" in none|ru|en|both) ;; *) exit 32;; esac',
        'fi',
    ]
    x=r+'/start.f18.original'
    cmd += [
        'if [ -e '+x+' ] || [ -L '+x+' ]; then',
        '  [ -f '+x+' ] && [ ! -L '+x+' ] && [ "$(stat -c %u:%g:%h '+x+' 2>/dev/null)" = 0:0:1 ] || exit 32',
        'fi',
    ]
    # Only explicitly enumerated, checked files; no rm -rf and no wildcard deletions.
    for x in nine:
        cmd.append('[ -f '+x+' ] && [ ! -L '+x+' ] || exit 32')
    cmd += ['rm '+' '.join(nine)+' || exit 33', 'rmdir '+r+'/payload || exit 34']
    cmd += ['rm '+r+'/owner '+r+'/disabled '+r+'/start.sh '+r+'/cron_before || exit 35',
            'if [ -e '+r+'/start.f18.original ]; then rm '+r+'/start.f18.original || exit 36; fi',
            'if [ -e '+r+'/luci_added ]; then rm '+r+'/luci_added || exit 36; fi',
            'rmdir '+r+' || exit 37',
            '[ ! -e '+r+' ] && [ ! -L '+r+' ] || exit 38',
            'printf "DATA_REMOVED\\n"']
    return '\n'.join(cmd)


@dataclass(frozen=True)
class Receipt:
    state:str
    autostart:str='unknown'
    mounts:str='unknown'
    languages_added:str='unknown'
    def text(self,lang='ru'):
        return '\n'.join([
            'BE6500 RN02 / MiWiFi 1.0.64 — portable RU/EN management',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'autostart='+self.autostart,
            'five_mounts='+self.mounts,
            'initially_missing_luci_language_options='+self.languages_added,
            'firmware_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'stock_luci_web_templates_overwritten=NO',
            'uci_language_options_ownership_managed=YES_FOR_NEW_INSTALL',
            'router_reboot=NO',
            'manual_rollback_not_a_firmware_downgrade=YES',
            '',
        ])


def _disable_initial_install_without_cron():
    """Only for a committed first installation interrupted before cron write."""
    r=f18.ROOT
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+r+' ] && [ ! -L '+r+' ] || exit 12',
        '[ "$(stat -c %a:%u:%g '+r+' 2>/dev/null)" = 700:0:0 ] || exit 13',
        '[ "$(cat '+r+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 14',
        '[ -f '+r+'/enabled ] && [ ! -L '+r+'/enabled ] || exit 15',
        '[ ! -e '+r+'/disabled ] && [ ! -L '+r+'/disabled ] || exit 16',
        '[ "$(grep -F -x -c "'+f18.LINE+'" '+f18.CRON+' 2>/dev/null || true)" = 0 ] || exit 17',
        'mv '+r+'/enabled '+r+'/disabled || exit 18',
        '[ ! -e '+r+'/enabled ] && [ -f '+r+'/disabled ] || exit 19',
        'printf "DISABLED\\n"',
    ])


def uninstall(session):
    """Two-phase deletion: never unmount active LuCI web UI. Remove only owned
    cron/persistent data and let a USER-INITIATED reboot retire tmpfs overlays.
    """
    stage=plan_removal(session)
    if stage=='ABSENT':return Receipt('ALREADY_ABSENT','absent','none')
    if stage=='REBOOT_PENDING':return Receipt('REBOOT_REQUIRED','absent','temporary_until_reboot')
    status=f18._read_status(session)
    lockcheck='[ ! -e /tmp/be65v11_cron_lock ] && [ ! -L /tmp/be65v11_cron_lock ] && printf "IDLE\n"'
    f18._run(session,lockcheck,'IDLE\n','clean_cron_not_running')
    if status['enabled']=='yes':
        if status['cron_line']=='present': f18.disable(session)
        else: f18._run(session,_disable_initial_install_without_cron(),
                       'DISABLED\n','disable_unfinished_install')
    # Confirm owner, expected path and Chinese locale again before persistent changes.
    if status['cron_line']=='present':
        f18._run(session,_cron_remove_command(),'CRON_REMOVED\n','clean_remove_own_cron')
    now=f18._read_status(session)
    if now!={'directory':'owned','enabled':'absent','cron_line':'absent'}:
        raise SafetyError('Удаление не завершено: отключение автозапуска не подтверждено. '
                          'Повторная попытка допускается только после проверки состояния.')
    # Stop our cron first, then remove only LuCI entries introduced by us.
    # The owned marker is retained until both UCI restore and data removal pass.
    factory.restore(session)
    # Do NOT unmount F19 overlays while the browser may be using them. Their RAM
    # backing disappears on a normal reboot; no change to firmware, firewall or SSH.
    f18._run(session,_erase_owned_data_command(),'DATA_REMOVED\n','clean_remove_owned_data')
    after=f18._read_status(session)
    live=state11.inspect(session).flags
    mode=_mount_mode(live)
    if after!={'directory':'absent','enabled':'absent','cron_line':'absent'}:
        raise SafetyError('Удаление не завершено: проверка собственных файлов и cron не прошла.')
    if mode=='OWN_FIVE':return Receipt('REBOOT_REQUIRED','absent','temporary_until_reboot')
    if mode=='NONE' and live['owner']=='absent':return Receipt('OWN_LOCALE_REMOVED','absent','none')
    raise SafetyError('Постоянные файлы удалены, но временное состояние отличается от ожидаемого. '
                      'Не выполняйте повторные изменения; требуется отдельная проверка.')
