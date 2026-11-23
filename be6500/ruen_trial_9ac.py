"""9AC — optional, RAM-only RU/EN UI trial for a known RN02/1.0.64.

This is NOT a permanent install. All copied candidate bytes live under /tmp.
Never writes firmware partitions, /data, cron, firewall, the SSH hook or XMiR.
Unmounting or reboot clears the overlay; UI language selection may change UCI,
so a normal uninstall must restore zh_cn before taking down the overlay.
"""
from __future__ import annotations
import hashlib
import io
import json
import re
import time
import zipfile
from pathlib import Path

from .core import SafetyError
from .ruen_live_rebase import (load_9aa, RECEIPT_BACKUP_SHA256,
                               _verified_zip_bytes, TARGET_KEYS)
from .ruen_originals_backup import TARGETS, guard_command
from .xmir_one_byte_switch import create_plan
from .router_language_diagnostics import inspect_language_inventory

PROTOCOL = 'BE6500_RUEN_RAM_TRIAL_9AC'
RECEIPT_REBASE_SHA256 = '926158f478ddea89c37617a48f8d578544df1d18a3f5c829f9d60af69c42f5b1'
ROOT = '/tmp/be6500_ruen_9ac'
MARK = 'BE6500_RUEN_9AC_OWNED_DIRECTORY'
SHA = re.compile('[0-9a-f]{64}\\Z')
LOCATIONS = {
    'ru': '/usr/lib/lua/luci/i18n/base.ru.lmo',
    'en': '/usr/lib/lua/luci/i18n/base.en.lmo',
    'gjs': '/usr/lib/lua/luci/view/web/inc/g.js.htm',
    'sysinfo': '/usr/lib/lua/luci/view/web/inc/sysinfo.htm',
    'sysinfo_ap': '/usr/lib/lua/luci/view/web/inc/sysinfo_ap.htm',
}
MENUS = {
    'sysinfo': (b'<%if romChannel == "release" then%>', b'<%if true then%>'),
    'sysinfo_ap': (b'<%if romChannel == "release" and features["system"]["i18n"] == "1"  then%>', b'<%if true then%>'),
}



# The language menu can already contain a patched guard in a live 9AA
# template. The former code compared two fixed strings against the *whole*
# template, so a harmless second occurrence elsewhere could block the trial.
# Identify the unique System Language block before interpreting its guard.
_LANG_HEADING = '<h3><%:设置系统语言%></h3>'.encode('utf-8')
_LANG_SELECT = b'<select name="lang" id="lang" class="beautify"></select>'
_LANG_BLOCK_OPEN = b'<div class="mod-uploadlog">'
_LANG_GUARD = re.compile(
    rb'(?P<guard><%if[ \t]+(?P<expr>[^<>%\r\n]{1,180}?)[ \t]+then[ \t]*%>)[ \t\r\n]*\Z'
)
_ALLOWED_LANG_GUARD = re.compile(
    rb'romChannel\s*==\s*"release"'
    rb'(?:\s+and\s+features\s*\[\s*"system"\s*\]'
    rb'\s*\[\s*"i18n"\s*\]\s*==\s*"1")?\Z'
)


def _patch_one_language_menu(raw: bytes, key: str) -> bytes:
    """Enable exactly the System Language panel, preserving every other byte.

    Only the two stock-style conditions or an already enabled `true` guard
    are supported. An unfamiliar template stops BEFORE connecting to SSH.
    """
    if key not in MENUS or raw.count(_LANG_HEADING) != 1:
        raise SafetyError('9AC: блок выбора языка неоднозначен ('+key+'); отказ.')
    head = raw.index(_LANG_HEADING)
    # The heading must belong to the immediately preceding panel header.
    prefix = raw[:head]
    anchor = re.search(
        rb'<div class="mod-uploadlog">\s*<div class="hd">\s*\Z',prefix
    )
    if anchor is None:
        raise SafetyError('9AC: структура языкового блока не подтверждена ('+key+'); отказ.')
    guard = _LANG_GUARD.search(raw[:anchor.start()])
    if guard is None:
        raise SafetyError('9AC: начало языкового блока не подтверждено ('+key+'); отказ.')
    # Make sure the panel closes as a simple non-nested Lua conditional.
    tail = raw[head+len(_LANG_HEADING):]
    close = tail.find(b'<%end%>')
    if close < 0 or close > 800:
        raise SafetyError('9AC: окончание языкового блока не подтверждено ('+key+'); отказ.')
    panel = tail[:close]
    if (panel.count(_LANG_SELECT) != 1 or b'<%if' in panel or b'<%end' in panel
            or b'<%else' in panel or b'<%elseif' in panel):
        raise SafetyError('9AC: содержимое языкового блока изменено ('+key+'); отказ.')
    # Also require the end tag to follow the closing divs; prohibit a partial
    # or nested fragment from accidentally being treated as our menu.
    if not re.search(rb'</div>\s*</div>\s*\Z',panel):
        raise SafetyError('9AC: границы языкового блока не подтверждены ('+key+'); отказ.')
    expr = guard.group('expr').strip()
    if expr == b'true':
        # Already enabled in private baseline: do not patch any other `true`.
        return raw
    if _ALLOWED_LANG_GUARD.fullmatch(expr) is None:
        raise SafetyError('9AC: неизвестное условие языкового блока ('+key+'); отказ.')
    start, end = guard.span('guard')
    return raw[:start] + b'<%if true then%>' + raw[end:]


def sha(data): return hashlib.sha256(data).hexdigest()


def load_private_pair(b9aa: str | Path, b9ab: str | Path):
    """No private contents leave owner's PC; build a five-file trial plan."""
    m, old = load_9aa(Path(b9aa), RECEIPT_BACKUP_SHA256)
    p = Path(b9ab)
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 1_000_000:
            raise ValueError('bad size')
        raw = p.read_bytes()
        if sha(raw) != RECEIPT_REBASE_SHA256:
            raise ValueError('wrong receipt')
        z = _verified_zip_bytes(raw, 6, 900_000)
        try:
            recipe = json.loads(z.read('recipe.json'))
            if set(z.namelist()) != {'recipe.json'} | {'payload/'+x+'.bin' for x in TARGET_KEYS}:
                raise ValueError('members')
            if (recipe.get('protocol') != 'BE6500_RUEN_LIVE_REBASE_9AB' or
                    recipe.get('device') != 'Xiaomi BE6500 RN02' or
                    recipe.get('firmware') != 'MiWiFi 1.0.64' or
                    recipe.get('kind') != 'PRIVATE_OFFLINE_INSTALL_CANDIDATE' or
                    recipe.get('not_an_installer') is not True or
                    recipe.get('install_authorized') is not False or
                    recipe.get('router_write') != 'NONE' or
                    recipe.get('private_baseline_9aa_sha256') != RECEIPT_BACKUP_SHA256 or
                    recipe.get('luci_config_sha256') != m['baseline_luci_sha256'] or
                    recipe.get('firewall_config_sha256') != m['baseline_firewall_sha256'] or
                    recipe.get('template_origin_factory_verified') is not False or
                    set(recipe.get('sources',{})) != set(TARGET_KEYS) or
                    set(recipe.get('targets',{})) != set(TARGET_KEYS)):
                raise ValueError('recipe')
            out = {}
            for key, target, _, limit in TARGETS:
                original = m['files'][key]
                src, dst = recipe['sources'][key], recipe['targets'][key]
                if (src.get('path') != target or dst.get('path') != target or
                        src.get('present') != original['present'] or
                        src.get('sha256') != (original['meta']['sha256'] if original['present'] else None) or
                        src.get('mode') != (original['meta']['mode'] if original['present'] else None) or
                        src.get('uid') != (original['meta']['uid'] if original['present'] else None) or
                        src.get('gid') != (original['meta']['gid'] if original['present'] else None) or
                        dst.get('name') != 'payload/'+key+'.bin'):
                    raise ValueError('source/target')
                data = z.read('payload/'+key+'.bin')
                if (len(data) > limit or len(data) != dst.get('size') or
                        sha(data) != dst.get('sha256')):
                    raise ValueError('hash')
                out[key] = data
        finally:
            z.close()
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, UnicodeError):
        raise SafetyError('9AC: приватные ZIP 9AA/9AB не соответствуют квитанциям; запись запрещена.') from None
    for key in MENUS:
        out[key] = _patch_one_language_menu(out[key], key)
    # The two menu changes above are *RAM-only*, on top of the five 9AB anchors.
    return m, out


def _exec(session, script, *, timeout=30, expected=None):
    try:
        rc, out, err = session.run(script, timeout=timeout, limit=256)
    except Exception:
        raise SafetyError('9AC: SSH-соединение прервано; состояние пробной подмены неизвестно. Не повторяйте запуск.') from None
    if rc or err.strip() or (expected is not None and out != expected):
        raise SafetyError('9AC: защитная проверка или действие не подтвердились. Не повторяйте запуск вслепую.')
    return out


def _inventory_gate(session, web):
    report = inspect_language_inventory(session, verified_web=web)
    f, p = dict(report.flags), dict(report.paths)
    checks = {'firewall_lang':'yes', 'firewall_lang_enabled':'no', 'firewall_lang_path':'expected',
              'firewall_ssh_ours':'yes', 'mount_luci':'no','mount_xq':'no',
              'cron_lang':'no','boot_lang':'no','luci_ru':'yes','luci_en':'yes','luci_lang':'other'}
    if any(f.get(k) != v for k,v in checks.items()):
        # 9AA originally classified zh_cn as "other"; intentional legacy enum.
        raise SafetyError('9AC: действующее состояние XMiR, языков или SSH отличается от ожидаемого.')
    if any(p.get(k) != 'absent' for k in ('installed_ru','installed_en','lang_script','stage_ru','stage_en')):
        raise SafetyError('9AC: ранее существовавшие языковые файлы либо XMiR не соответствуют копии 9AA.')


def _preflight(session, plan, m):
    guard = guard_command(plan).splitlines()
    if guard[-1] != "printf 'READY|BE6500_RUEN_BASELINE_9AA\\n'":
        raise SafetyError('9AC: эталонная защитная проверка 9AA неожиданно изменилась.')
    lines = guard[:-1] + [
        '[ -z "$(uci -q changes luci 2>/dev/null)" ] || exit 40',
        '[ "$(uci -q get luci.languages.ru 2>/dev/null)" = "Русский" ] || exit 41',
        '[ "$(uci -q get luci.languages.en 2>/dev/null)" = "English" ] || exit 42',
        'for t in cp mount umount grep sha256sum stat mkdir chmod chown awk cat cut; do command -v "$t" >/dev/null 2>&1 || exit 43; done',
        '[ -r /proc/self/mountinfo ] || exit 53',
        # 9AC source files are all under RAM-backed /tmp; reject unexpected /tmp layouts.
        "awk '$5==\"/tmp\" { n++; for(i=7;i<=NF;i++)if($i==\"-\")break; if($(i+1)==\"tmpfs\" && $6 ~ /(^|,)rw(,|$)/) good++ } END{exit !(n==1&&good==1)}' /proc/self/mountinfo || exit 54",
        r"awk '$5 ~ /^\/usr\/lib\/lua\/luci\/i18n(\/|$)/ || $5 ~ /^\/usr\/lib\/lua\/luci\/view\/web\/inc(\/|$)/ { bad++ } END{exit !(bad==0)}' /proc/self/mountinfo || exit 55",
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 44',
        '[ -d /usr/lib/lua/luci/i18n ] && [ ! -L /usr/lib/lua/luci/i18n ] || exit 45',
        '[ -d /usr/lib/lua/luci/view/web/inc ] && [ ! -L /usr/lib/lua/luci/view/web/inc ] || exit 46',
        'if grep -Fq " /usr/lib/lua/luci/i18n " /proc/mounts || grep -Fq " /usr/lib/lua/luci/view/web/inc " /proc/mounts; then exit 47; fi',
        'hh() { x=$(sha256sum "$1" 2>/dev/null) || exit 48; printf "%s" "${x%% *}"; }',
    ]
    for key,path,_,_ in TARGETS:
        entry=m['files'][key]
        if not entry['present']:
            lines.append(f'[ ! -e {path} ] && [ ! -L {path} ] || exit 49')
        else:
            meta=entry['meta']
            lines.append(f'[ -f {path} ] && [ ! -L {path} ] || exit 50')
            lines.append(f'[ "$(hh {path})" = {meta["sha256"]} ] || exit 51')
            lines.append(f'[ "$(stat -c %a:%u:%g:%s:%h {path})" = "{meta["mode"]}:{meta["uid"]}:{meta["gid"]}:{meta["size"]}:1" ] || exit 52')
    lines += ['printf "READY|'+PROTOCOL+'\\n"']
    return '\n'.join(lines)


def _send_file(session, key, data):
    """Stream one bounded verified file over authenticated SSH stdin to /tmp only."""
    if key not in TARGET_KEYS or not isinstance(data, bytes) or len(data) > 270_000:
        raise SafetyError('9AC: неподтверждённый файл для RAM-подмены.')
    target=ROOT+'/payload/'+key+'.bin'
    cmd='[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+MARK+' ] && [ ! -e '+target+' ] && [ ! -L '+target+' ] && umask 077 && cat > '+target
    channel=None
    try:
        tr=session.transport
        if tr is None or not tr.is_authenticated(): raise ValueError('not authenticated')
        channel=tr.open_session(timeout=10)
        channel.settimeout(20)
        channel.exec_command(cmd)
        for i in range(0,len(data),8192):
            channel.sendall(data[i:i+8192])
        channel.shutdown_write()
        deadline=time.monotonic()+30
        while not channel.exit_status_ready():
            if time.monotonic()>deadline: raise ValueError('upload timeout')
            time.sleep(.04)
        if channel.recv_exit_status()!=0 or channel.recv_ready() or channel.recv_stderr_ready():
            raise ValueError('upload failed')
    except Exception:
        raise SafetyError('9AC: передача RAM-файла прервана; не повторяйте вслепую.') from None
    finally:
        if channel is not None: channel.close()
    _exec(session,'[ -f '+target+' ] && [ ! -L '+target+' ] && '
          '[ "$(stat -c %s '+target+')" = '+str(len(data))+' ] && '
          '[ "$(sha256sum '+target+' | cut -d " " -f1)" = '+sha(data)+' ] && '
          'printf "OK\\n"',expected='OK\n')


def trial_start(session,b9l,b9aa,b9ab,*,web=None):
    """Trial is intentionally volatile. No persistent hooks/UCI are added."""
    from .ruen_originals_backup import _gate_inventory as backup_inv_gate
    from .router_language_diagnostics import inspect_language_inventory as inspect
    m,files=load_private_pair(b9aa,b9ab)
    plan=create_plan(b9l)
    if m['baseline_firewall_sha256'] != plan.disabled_sha or m['baseline_luci_sha256'] != plan.luci_sha:
        raise SafetyError('9AC: состояние 9L и 9AA отличается; остановка.')
    backup_inv_gate(inspect(session,verified_web=web))
    # 9AA inventory requires quarantined paths, while additional language flags are checked below.
    _inventory_gate(session,web)
    _exec(session,_preflight(session,plan,m),expected='READY|'+PROTOCOL+'\n')
    _exec(session,'umask 077; [ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 2; '
          'mkdir -m 700 '+ROOT+' && mkdir -m 700 '+ROOT+'/payload '+ROOT+'/mirror '+ROOT+'/mirror/i18n '+ROOT+'/mirror/inc || exit 3; '
          "printf '%s' '"+MARK+"' > "+ROOT+'/owner || exit 4; printf "READY\\n"',expected='READY\n')
    for key in TARGET_KEYS: _send_file(session,key,files[key])
    # Keep all live copies as-is except five expected changes. Binding is temporary.
    lines=['[ -f '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+MARK+' ] || exit 10',
           'for x in /usr/lib/lua/luci/i18n /usr/lib/lua/luci/view/web/inc; do [ -d "$x" ] && [ ! -L "$x" ] || exit 11; done',
           'if grep -Fq " /usr/lib/lua/luci/i18n " /proc/mounts || grep -Fq " /usr/lib/lua/luci/view/web/inc " /proc/mounts; then exit 12; fi',
           'cp -a /usr/lib/lua/luci/i18n/. '+ROOT+'/mirror/i18n/ || exit 13',
           'cp -a /usr/lib/lua/luci/view/web/inc/. '+ROOT+'/mirror/inc/ || exit 14']
    for key,path,_,_ in TARGETS:
        dst=ROOT+'/mirror/'+('i18n/base.'+key+'.lmo' if key in ('ru','en') else 'inc/'+path.rsplit('/',1)[-1])
        lines += [f'[ ! -L {dst} ] || exit 56',
                  f'cp {ROOT}/payload/{key}.bin {dst} || exit 15']
        meta=m['files'][key]['meta']
        mode=meta['mode'] if meta else '644'
        uid=meta['uid'] if meta else 0
        gid=meta['gid'] if meta else 0
        lines += [f'chmod {mode} {dst} && chown {uid}:{gid} {dst} || exit 16',
                  f'[ "$(sha256sum {dst} | cut -d " " -f1)" = {sha(files[key])} ] || exit 17']
    # Neither mount point may already be in use. Check inode identity after binding.
    # Failure of second bind attempts to unmount the first; reboot clears both.
    lines += ['mount -o bind '+ROOT+'/mirror/i18n /usr/lib/lua/luci/i18n || exit 20',
              'mount -o bind '+ROOT+'/mirror/inc /usr/lib/lua/luci/view/web/inc || { umount /usr/lib/lua/luci/i18n; exit 21; }',
              "awk '$5==\"/usr/lib/lua/luci/i18n\"{a++} $5==\"/usr/lib/lua/luci/view/web/inc\"{b++} END{exit !(a==1&&b==1)}' /proc/self/mountinfo || { umount /usr/lib/lua/luci/view/web/inc; umount /usr/lib/lua/luci/i18n; exit 23; }",
              '[ "$(stat -c %d:%i '+ROOT+'/mirror/i18n)" = "$(stat -c %d:%i /usr/lib/lua/luci/i18n)" ] || { umount /usr/lib/lua/luci/view/web/inc; umount /usr/lib/lua/luci/i18n; exit 24; }',
              '[ "$(stat -c %d:%i '+ROOT+'/mirror/inc)" = "$(stat -c %d:%i /usr/lib/lua/luci/view/web/inc)" ] || { umount /usr/lib/lua/luci/view/web/inc; umount /usr/lib/lua/luci/i18n; exit 25; }']
    for key,path,_,_ in TARGETS:
        lines += [f'[ "$(sha256sum {path} | cut -d " " -f1)" = {sha(files[key])} ] || {{ umount /usr/lib/lua/luci/view/web/inc; umount /usr/lib/lua/luci/i18n; exit 22; }}']
    lines += ['printf "MOUNTED|'+PROTOCOL+'\\n"']
    _exec(session,'\n'.join(lines),timeout=85,expected='MOUNTED|'+PROTOCOL+'\n')
    return Receipt('TRIAL_MOUNTED_VOLATILE_FILES_ONLY',router_write='TMPFS_BIND_ONLY')


def trial_cancel(session,*,web=None):
    """Revert only our verified bind mounts. If UCI language changed, STOP safely.

    Intentionally does not delete /tmp data or touch firmware/firewall/SSH.
    Reboot clears /tmp bind mounts, but may retain selected language because
    the stock web set_language API can persist UCI. Require zh_cn first.
    """
    script='\n'.join([
        '[ "$(id -u)" = 0 ] || exit 10',
        '[ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ] && [ "$(cat '+ROOT+'/owner)" = '+MARK+' ] || exit 11',
        '[ "$(uci -q get luci.main.lang)" = zh_cn ] || exit 12',
        # An already removed trial is a read-only success only when both
        # mounts are absent, language is zh_cn and an owned mirror exists.
        'if awk \'$5=="/usr/lib/lua/luci/i18n"{a++} $5=="/usr/lib/lua/luci/view/web/inc"{b++} END{exit !(a==0&&b==0)}\' /proc/self/mountinfo; then',
        '  [ -d '+ROOT+'/mirror/i18n ] && [ -d '+ROOT+'/mirror/inc ] || exit 27',
        '  [ "$(stat -c %d:%i '+ROOT+'/mirror/i18n)" != "$(stat -c %d:%i /usr/lib/lua/luci/i18n)" ] || exit 28',
        '  [ "$(stat -c %d:%i '+ROOT+'/mirror/inc)" != "$(stat -c %d:%i /usr/lib/lua/luci/view/web/inc)" ] || exit 29',
        '  printf "ALREADY_REMOVED|'+PROTOCOL+'\\n"; exit 0',
        'fi',
        "awk '$5==\"/usr/lib/lua/luci/i18n\"{a++} $5==\"/usr/lib/lua/luci/view/web/inc\"{b++} END{exit !(a==1&&b==1)}' /proc/self/mountinfo || exit 13",
        '[ "$(stat -c %d:%i '+ROOT+'/mirror/i18n)" = "$(stat -c %d:%i /usr/lib/lua/luci/i18n)" ] || exit 14',
        '[ "$(stat -c %d:%i '+ROOT+'/mirror/inc)" = "$(stat -c %d:%i /usr/lib/lua/luci/view/web/inc)" ] || exit 17',
        'umount /usr/lib/lua/luci/view/web/inc || exit 15',
        'umount /usr/lib/lua/luci/i18n || exit 16',
        'printf "CANCELLED|'+PROTOCOL+'\\n"'])
    out=_exec(session,script,timeout=30)
    if out=='ALREADY_REMOVED|'+PROTOCOL+'\n':
        return Receipt('TRIAL_ALREADY_REMOVED',router_write='NONE')
    if out=='CANCELLED|'+PROTOCOL+'\n':
        return Receipt('TRIAL_REMOVED',router_write='TMPFS_BIND_ONLY')
    raise SafetyError('9AC: неожиданное состояние после снятия временной локализации.')


class Receipt:
    def __init__(self,state,router_write):self.state=state;self.router_write=router_write
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN volatile trial',
                          'protocol='+PROTOCOL,'state='+self.state,
                          'ram_overlay_survives_reboot=NO',
                          'web_language_change_may_persist=YES',
                          'cancel_requires_zh_cn=YES',
                          'permanent_ru_en_installed=NO',
                          'firewall_modified=NO','ssh_root_modified=NO',
                          'xmir_modified=NO','router_reboot=NO',
                          'router_write='+self.router_write,'private_contents_exported=NO',''))
