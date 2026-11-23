"""F2: exact, read-only boot-eligibility facts for v10 persistent RU/EN.

A current-state snapshot does not prove boot order. This module does not
install, remove, mount, change UCI, read private payloads, or authorize writes.
"""
from __future__ import annotations
from .core import SafetyError
from .ruen_v10_trial import MOUNTS

PROTOCOL = 'BE6500_RUEN_PERMANENT_BOOT_FACTS_F2'
KEYS = ('root','data_volume','data_room','ssh_hook_reference',
        'localization_slot','pending_firewall_changes','firewall_init',
        'luci_targets','v10_mounts','language','tools')
CHOICES = {
    'root': {'yes'},
    'data_volume': {'ubi_rw','other','unknown'},
    'data_room': {'at_least_16MiB','below_16MiB','unknown'},
    'ssh_hook_reference': {'known','other','absent'},
    'localization_slot': {'free','occupied','unknown'},
    'pending_firewall_changes': {'no','yes','unknown'},
    'firewall_init': {'executable','missing'},
    'luci_targets': {'present','not_ready'},
    'v10_mounts': {'none','present'},
    'language': {'zh_cn','ru','en','other','unknown'},
    'tools': {'yes','no'},
}


def command() -> str:
    # Only allowlisted values are printed. No pathname, UCI value, passwords,
    # router serial number, file content or user-supplied strings are emitted.
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] && [ -r /proc/self/mountinfo ] || exit 12',
        'printf "root=yes\\n"',
        "if awk '$2==\"/data\" { n++; if (($1==\"ubi1_1\" || $1==\"ubi1:cfg\" || $1==\"/dev/ubi1_1\") && $3==\"ubifs\" && $4 ~ /(^|,)rw(,|$)/) ok++ } END { exit !(n==1 && ok==1) }' /proc/mounts; then printf 'data_volume=ubi_rw\\n'; else printf 'data_volume=other\\n'; fi",
        'room=unknown',
        'if command -v df >/dev/null 2>&1; then',
        '  r=$(LC_ALL=C df -k /data 2>/dev/null | awk \'NR>1 {last=$4} END {if (last ~ /^[0-9]+$/) print last; else print "unknown"}\')',
        '  case "$r" in unknown|"") :;; *) if [ "$r" -ge 16384 ] 2>/dev/null; then room=at_least_16MiB; else room=below_16MiB; fi;; esac',
        'fi',
        'printf "data_room=%s\\n" "$room"',
        'sshpath=$(uci -q get firewall.be6500_ssh.path 2>/dev/null) || sshpath=""',
        'case "$sshpath" in /data/be6500_ssh/start_ssh.sh) echo ssh_hook_reference=known;; "") echo ssh_hook_reference=absent;; *) echo ssh_hook_reference=other;; esac',
        'slot=free',
        'if [ -e /data/be6500_ruen ] || [ -L /data/be6500_ruen ]; then slot=occupied; fi',
        'if uci -q get firewall.be6500_ruen >/dev/null 2>&1; then slot=occupied; fi',
        'pending=unknown',
        'changes=$(uci -q changes firewall 2>/dev/null) && { if [ -n "$changes" ]; then pending=yes; else pending=no; fi; }',
        'printf "localization_slot=%s\\n" "$slot"',
        'printf "pending_firewall_changes=%s\\n" "$pending"',
        'if [ -x /etc/init.d/firewall ]; then echo firewall_init=executable; else echo firewall_init=missing; fi',
        'targets=present',
    ]
    for _, dest, _ in MOUNTS:
        mode='-d' if dest.endswith(('i18n','inc')) else '-f'
        lines.append(f'[ {mode} {dest} ] && [ ! -L {dest} ] || targets=not_ready')
    lines += [
        'printf "luci_targets=%s\\n" "$targets"',
        'mounts=none',
    ]
    for _,dest,_ in MOUNTS:
        lines.append(f"if awk '$5==\"{dest}\" {{n++}} END {{exit (n==0)}}' /proc/self/mountinfo; then mounts=present; fi")
    lines += [
        'printf "v10_mounts=%s\\n" "$mounts"',
        'lang=$(uci -q get luci.main.lang 2>/dev/null) || lang=unknown',
        'case "$lang" in zh_cn|ru|en) :;; unknown|"") lang=unknown;; *) lang=other;; esac',
        'printf "language=%s\\n" "$lang"',
        'tools=yes',
        'for x in uci awk stat sha256sum mount umount cp chmod chown mkdir; do command -v "$x" >/dev/null 2>&1 || tools=no; done',
        'printf "tools=%s\\n" "$tools"',
        f'printf "END|{PROTOCOL}\\n"',
    ]
    s='\n'.join(lines)
    if len(s.encode('utf-8'))>8500:raise AssertionError('F2 read-only probe command too long')
    return s


class Report:
    def __init__(self, flags): self.flags=dict(flags)
    def text(self, lang='ru'):
        f=self.flags
        # A snapshot cannot establish that /data is available *before* firewall
        # launches, nor that the boot hook will run after the filesystem is ready.
        prerequisite=(f['data_volume']=='ubi_rw' and f['data_room']=='at_least_16MiB'
            and f['localization_slot']=='free' and f['pending_firewall_changes']=='no'
            and f['firewall_init']=='executable' and f['luci_targets']=='present'
            and f['tools']=='yes' and f['ssh_hook_reference']=='known')
        state='CANDIDATE_FOR_OFFLINE_BOOT_REVIEW' if prerequisite else 'STOP_PREREQUISITE_UNCONFIRMED'
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN persistent readiness (read only)',
            'protocol='+PROTOCOL,'state='+state,
            *(k+'='+f[k] for k in KEYS),
            'boot_order=NOT_PROVEN', 'future_boot_behavior=NOT_PROVEN',
            'stock_files_modified=NO','persistent_write_authorized=NO',
            'router_write=NONE','private_contents_exported=NO',''))


def parse(out: str) -> Report:
    if not isinstance(out,str) or len(out)>1400:raise SafetyError('F2: слишком длинный ответ. Отказ.')
    lines=out.splitlines()
    if len(lines)!=len(KEYS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('F2: неверная структура ответа. Изменений нет.')
    flags={}
    for k,line in zip(KEYS,lines[:-1]):
        prefix=k+'='
        if not line.startswith(prefix) or line[len(prefix):] not in CHOICES[k]:
            raise SafetyError('F2: неизвестная категория ответа. Изменений нет.')
        flags[k]=line[len(prefix):]
    return Report(flags)


def inspect(session):
    try:
        rc,out,err=session.run(command(),timeout=30,limit=1600)
    except Exception:
        raise SafetyError('F2: проверка автозапуска не завершилась. Изменений нет.') from None
    if rc!=0 or err.strip():raise SafetyError('F2: диагностика завершилась ошибкой. Изменений нет.')
    return parse(out)
