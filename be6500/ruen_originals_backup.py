"""Stage 9AA FIX1: one-time, read-only backup of five live RU/EN targets.

This performs no remote writes, bind mounts, reloads or UCI commits. After the
user's 9Y/9Z successful results, it establishes a trustworthy *local* baseline
for later installation/removal. Unexpected source files fail closed rather than
being silently treated as factory originals. Existing bytes stay only in an owner's
private PC ZIP (never printed in receipts).
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import zipfile

from .core import SafetyError
from .router_language_diagnostics import inspect_language_inventory
from .xmir_one_byte_switch import create_plan
from .xmir_legacy_quarantine import FILES as OLD_FILES, HOLD_SUFFIX, verify_private_9e
from .ruen_payload_gate import verify_candidate

PROTOCOL = 'BE6500_RUEN_BASELINE_9AA'
ROOT = '/usr/lib/lua/luci/'
# These hashes were captured at stage 8 WHILE XMiR was active.
# They are NOT factory fingerprints and must NEVER be used as a precondition
# for backing up current live files after XMiR is disabled.
TARGETS = (
    ('ru', ROOT+'i18n/base.ru.lmo', None, 260000),
    ('en', ROOT+'i18n/base.en.lmo', None, 260000),
    ('gjs', ROOT+'view/web/inc/g.js.htm', 'cf72a0619bf64ee848935365225f1210f409c573fad962d0b25ec7391e71098f', 160000),
    ('sysinfo', ROOT+'view/web/inc/sysinfo.htm', '636f8735333a62e2fb9cb5856e0a86ca36c0670fcf0a1aedf8d90844c51d27e1', 32000),
    ('sysinfo_ap', ROOT+'view/web/inc/sysinfo_ap.htm', '3a2ff8398a497d356836eb757848639424227aba2d8e0d1fda3806cc472816f9', 32000),
)
assert len(TARGETS) == 5 and all(re.fullmatch(r'/[A-Za-z0-9/._-]+', p) for _,p,_,_ in TARGETS)
SHA = re.compile(r'[0-9a-f]{64}\Z')
META = re.compile(r'META\|([0-7]{3,4})\|(\d{1,10})\|(\d{1,10})\|(\d{1,5})\|(\d{1,8})\|([0-9a-f]{64})\Z')


def _hash(data:bytes)->str:
    return sha256(data).hexdigest()


def _gate_inventory(report):
    flags, paths = dict(report.flags),dict(report.paths)
    for k, expected in {'firewall_lang':'yes','firewall_lang_enabled':'no',
                        'firewall_lang_path':'expected','firewall_ssh_ours':'yes',
                        'mount_luci':'no','mount_xq':'no',
                        'cron_lang':'no','boot_lang':'no'}.items():
        if flags.get(k)!=expected:
            raise SafetyError('RU/EN 9AA: XMiR не отключён, есть старое монтирование либо SSH отличается; отказ.')
    for k in ('lang_script','stage_ru','stage_en'):
        if paths.get(k)!='absent':
            raise SafetyError('RU/EN 9AA: три файла XMiR не находятся в подтверждённом карантине.')


def guard_command(plan):
    """Strict fixed-shell guard; no file contents sent out or written on router."""
    for h in (plan.disabled_sha,plan.luci_sha):
        if not SHA.fullmatch(h): raise SafetyError('RU/EN 9AA: неверная контрольная сумма конфигурации.')
    x=[
        '[ "$(id -u)" = 0 ] || exit 10',
        'for x in sha256sum stat uci grep; do command -v "$x" >/dev/null 2>&1 || exit 11; done',
        'for d in /etc/config /etc/crontabs/patches /usr/lib/lua/luci /usr/lib/lua/luci/i18n /usr/lib/lua/luci/view/web/inc; do [ -d "$d" ] && [ ! -L "$d" ] || exit 12; done',
        'for d in /etc/config/firewall /etc/config/luci; do [ -f "$d" ] && [ ! -L "$d" ] || exit 13; done',
        'if grep -Fq " /usr/lib/lua/luci " /proc/mounts || grep -Fq " /usr/share/xiaoqiang " /proc/mounts; then exit 14; fi',
        '[ "$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null)" = 0 ] || exit 15',
        '[ "$(uci -q get firewall.auto_lang_patch.path 2>/dev/null)" = /etc/crontabs/patches/lang_patch.sh ] || exit 16',
        '[ "$(uci -q get firewall.be6500_ssh 2>/dev/null)" = include ] || exit 17',
        '[ "$(uci -q get firewall.be6500_ssh.path 2>/dev/null)" = /data/be6500_ssh/start_ssh.sh ] || exit 18',
        '[ "$(uci -q get firewall.be6500_ssh.enabled 2>/dev/null)" = 1 ] || exit 19',
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 20',
        'for pkg in firewall luci; do [ -z "$(uci -q changes "$pkg" 2>/dev/null)" ] || exit 21; done',
        'hh() { v=$(sha256sum "$1" 2>/dev/null) || exit 22; printf "%s" "${v%% *}"; }',
        f'[ "$(hh /etc/config/firewall)" = {plan.disabled_sha} ] || exit 23',
        f'[ "$(hh /etc/config/luci)" = {plan.luci_sha} ] || exit 24',
    ]
    for _,src,n,digest in OLD_FILES:
        q=src+HOLD_SUFFIX
        x += [f'[ ! -e {src} ] && [ ! -L {src} ] || exit 25',
              f'[ -f {q} ] && [ ! -L {q} ] || exit 26',
              f'[ "$(stat -c %s {q} 2>/dev/null)" = {n} ] || exit 27',
              f'[ "$(hh {q})" = {digest} ] || exit 28']
    x += [f'[ "$(hh /etc/config/firewall)" = {plan.disabled_sha} ] || exit 29',
          "printf 'READY|BE6500_RUEN_BASELINE_9AA\\n'"]
    return '\n'.join(x)


def read_command(key):
    """Read exact pinned path. Output is local-only private data, never report text."""
    matches=[t for t in TARGETS if t[0]==key]
    if len(matches)!=1: raise SafetyError('RU/EN 9AA: неизвестный файл.')
    _,path,_,limit=matches[0]
    return '\n'.join((
        '[ "$(id -u)" = 0 ] || exit 10',
        'for x in sha256sum stat base64; do command -v "$x" >/dev/null 2>&1 || exit 11; done',
        f'if [ -L {path} ]; then exit 12; fi',
        f'if [ ! -e {path} ]; then printf "ABSENT|{PROTOCOL}|{key}\\n"; exit 0; fi',
        f'[ -f {path} ] && [ -r {path} ] || exit 13',
        f'n=$(stat -c %s {path} 2>/dev/null) || exit 14',
        f'case "$n" in ""|*[!0-9]*) exit 15;; esac; [ "$n" -le {limit} ] || exit 16',
        f'h=$(sha256sum {path} 2>/dev/null) || exit 17; h=${{h%% *}}',
        f'printf "BEGIN|{PROTOCOL}|{key}\\n"',
        f'stat -c "META|%a|%u|%g|%h|%s|$h" {path} || exit 18',
        "printf 'PAYLOAD\\n'",
        f'base64 {path} || exit 19',
        f'h2=$(sha256sum {path} 2>/dev/null) || exit 20; h2=${{h2%% *}}; [ "$h" = "$h2" ] || exit 21',
        f'[ "$(stat -c %s {path} 2>/dev/null)" = "$n" ] || exit 22',
        f'printf "\\nEND|{PROTOCOL}|{key}\\n"',
    ))


def parse_read(key, result):
    if key not in {t[0] for t in TARGETS} or not isinstance(result,str):
        raise SafetyError('RU/EN 9AA: неверный идентификатор файла.')
    _,_,expected,max_n=next(t for t in TARGETS if t[0]==key)
    if result==f'ABSENT|{PROTOCOL}|{key}\n':
        if expected is not None:
            raise SafetyError('RU/EN 9AA: заводской шаблон отсутствует.')
        return (None,None)
    if len(result) > (max_n*2)+1024 or '\ufffd' in result or '\x00' in result:
        raise SafetyError('RU/EN 9AA: объём прочитанных данных недопустим.')
    prefix=f'BEGIN|{PROTOCOL}|{key}\n'
    suffix=f'\nEND|{PROTOCOL}|{key}\n'
    if not result.startswith(prefix) or not result.endswith(suffix):
        raise SafetyError('RU/EN 9AA: чтение исходного файла не завершено.')
    body=result[len(prefix):-len(suffix)]
    metaline,sep,payload=body.partition('\nPAYLOAD\n')
    m=META.fullmatch(metaline)
    if not sep or m is None:
        raise SafetyError('RU/EN 9AA: некорректные метаданные файла.')
    mode,uid,gid,links,n_s,h=m.groups()
    n=int(n_s)
    if n>max_n or not 0<=int(uid)<2**32 or not 0<=int(gid)<2**32 or int(links)!=1:
        raise SafetyError('RU/EN 9AA: файл имеет неожиданный размер, владельца или ссылки.')
    if not re.fullmatch(r'[A-Za-z0-9+/=\r\n]*',payload):
        raise SafetyError('RU/EN 9AA: неверный алфавит передачи.')
    try:
        raw=base64.b64decode(payload.replace('\n','').replace('\r',''),validate=True)
    except (ValueError,binascii.Error):
        raise SafetyError('RU/EN 9AA: нарушена кодировка ответа.') from None
    if len(raw)!=n or _hash(raw)!=h:
        raise SafetyError('RU/EN 9AA: несовпадение SHA-256 исходного файла.')
    # A byte-identical backup of the CURRENT live file is the goal here.
    # Stage 8 hashes are historical samples, not verified factory hashes.
    # Still record the relationship for later review; never authorize install.
    meta={'mode':mode,'uid':int(uid),'gid':int(gid),'nlink':1,
          'size':n,'sha256':h}
    if expected is not None:
        meta['matches_stage8_xmir_active_capture']=(h==expected)
        meta['factory_origin_verified']=False
    return (raw,meta)


@dataclass(frozen=True)
class Receipt:
    state:str
    baseline_sha256:str
    existing_lmo:int
    stage8_matches:int
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN original files private backup',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'live_templates_backed_up=3',
            'live_templates_verified_as_factory=NO',
            'templates_matching_old_stage8_capture='+str(self.stage8_matches),
            'template_rebase_required=YES',
            'install_authorized=NO',
            'existing_language_catalogs='+str(self.existing_lmo),
            'private_backup_sha256='+self.baseline_sha256,
            'router_write=NONE',
            'xmir_legacy_files=QUARANTINED',
            'old_autostart=DISABLED',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'luci_config_modified=NO',
            'ru_en_installed=NO',
            'cleanup_authorized=NO',
            ''))


def backup_originals(session,archive_9l,archive_9e,destination,verified_web=None):
    """Create owner-only private ZIP on PC; refuse ambiguous state before saving."""
    dest=Path(destination)
    if dest.exists() or dest.is_symlink():
        raise SafetyError('RU/EN 9AA: приватный ZIP уже существует, перезапись запрещена.')
    plan=create_plan(archive_9l)
    verify_private_9e(archive_9e)
    verify_candidate()
    initial=inspect_language_inventory(session,verified_web=verified_web)
    _gate_inventory(initial)
    cmd=guard_command(plan)
    try: rc,out,err=session.run(cmd,timeout=35,limit=128)
    except Exception: raise SafetyError('RU/EN 9AA: предварительная проверка прервана.') from None
    if rc or err.strip() or out!=f'READY|{PROTOCOL}\n':
        raise SafetyError('RU/EN 9AA: карантин, SSH или UCI отличаются от ожидаемых; отказ без изменений.')
    files={};manifest={'protocol':PROTOCOL,'device':'Xiaomi BE6500 RN02',
                       'firmware':'MiWiFi 1.0.64','router_write':'NONE',
                       'baseline_luci_sha256':plan.luci_sha,'baseline_firewall_sha256':plan.disabled_sha,
                       'files':{},
                       'baseline_kind':'CURRENT_LIVE_BYTES_NOT_FACTORY_ASSERTION',
                       'factory_origin_verified':False,
                       'installation_authorized':False,
                       'template_rebase_required':True}
    for key,path,_,limit in TARGETS:
        try: rc,out,err=session.run(read_command(key),timeout=35,limit=limit*2+2048)
        except Exception: raise SafetyError('RU/EN 9AA: чтение исходных файлов прервано. ZIP не создан.') from None
        if rc or err.strip(): raise SafetyError('RU/EN 9AA: исходный файл не удалось безопасно прочесть. ZIP не создан.')
        raw,meta=parse_read(key,out)
        arc=f'files/{key}.bin'
        if raw is not None: files[arc]=raw
        manifest['files'][key]={'source_path':path,'present':raw is not None,
                                'archive_name':arc if raw is not None else None,
                                'meta':meta}
    # Verify same clean/disabled/quarantined state after all remote reads.
    final=inspect_language_inventory(session,verified_web=verified_web)
    _gate_inventory(final)
    if final!=initial:
        raise SafetyError('RU/EN 9AA: состояние роутера изменилось во время резервирования.')
    try: rc,out,err=session.run(cmd,timeout=35,limit=128)
    except Exception: raise SafetyError('RU/EN 9AA: финальная проверка прервана.') from None
    if rc or err.strip() or out!=f'READY|{PROTOCOL}\n':
        raise SafetyError('RU/EN 9AA: финальное состояние SSH/UCI не подтвердилось.')
    # Create without overwriting any existing file. Never store private data in reports.
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for arc,raw in sorted(files.items()): z.writestr(arc,raw)
        z.writestr('manifest.json',json.dumps(manifest,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    payload=buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        if z.testzip() is not None: raise SafetyError('RU/EN 9AA: локальный ZIP повреждён.')
        for arc,raw in files.items():
            if z.read(arc)!=raw: raise SafetyError('RU/EN 9AA: ZIP не сохранил исходные данные.')
    try:
        fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            with os.fdopen(fd,'wb') as h:
                h.write(payload);h.flush();os.fsync(h.fileno())
        except Exception:
            dest.unlink(missing_ok=True)
            raise
    except Exception:
        raise SafetyError('RU/EN 9AA: не удалось сохранить приватный ZIP на ПК; роутер не изменён.') from None
    return Receipt('BASELINE_SAVED_INSTALL_NOT_STARTED',_hash(payload),
                   sum(manifest['files'][k]['present'] for k in ('ru','en')),
                   sum(manifest['files'][k]['meta']['matches_stage8_xmir_active_capture']
                       for k in ('gjs','sysinfo','sysinfo_ap')))
