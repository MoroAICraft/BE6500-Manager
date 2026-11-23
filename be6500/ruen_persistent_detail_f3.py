"""F3: precise, strictly bounded read-only capacity and startup registration facts.

Read-only live snapshots CAN NOT prove a future boot sequence. Never authorize
persistent writes from this result. No file contents or user paths are exported.
"""
from __future__ import annotations
from .core import SafetyError
from . import ruen_persistent_readiness as f2
from .ruen_v10_trial import MAX_SIZE

PROTOCOL='BE6500_RUEN_PERMANENT_DETAIL_F3'
MAX_FREE_KIB=16_777_216  # bound any number in the report to 16 GiB
# Offline maximum v10 payload, NOT a persistent installation size estimate.
MAX_PAYLOAD_BYTES=sum(MAX_SIZE.values())


def command()->str:
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        # The observed /data mount must be uniquely identified as the approved UBIFS RW volume.
        '''awk '$2=="/data" {n++; if (($1=="ubi1_1" || $1=="ubi1:cfg" || $1=="/dev/ubi1_1") && $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/) ok++} END {exit !(n==1 && ok==1)}' /proc/mounts || exit 13''',
        'free=unknown',
        'if command -v df >/dev/null 2>&1; then',
        # Do not trust df's last line alone; require a single /data row, numeric size,
        # the expected Available column and the actual /data mount target.
        '''  free=$(LC_ALL=C df -k /data 2>/dev/null | awk 'NR==1 {h=($0 ~ /Available|Avail/); next} {n++; if (NF>=6 && $NF=="/data" && $4 ~ /^[0-9]+$/ && length($4)<=8) a=$4; else a="unknown"} END {if (h && n==1 && a ~ /^[0-9]+$/) print a; else print "unknown"}')''',
        'fi',
        f'''case "$free" in unknown|"") free=unknown;; *[!0-9]*) free=unknown;; *) if [ "$free" -gt {MAX_FREE_KIB} ] 2>/dev/null; then free=unknown; fi;; esac''',
        'printf "data_free_kib=%s\\n" "$free"',
        # Only classification of well-known rc.d entries; never print symlink paths.
        'count=0; unexpected=no',
        'for x in /etc/rc.d/S*firewall; do',
        '  if [ -e "$x" ] || [ -L "$x" ]; then',
        '    count=$((count+1))',
        '    [ -L "$x" ] && [ -x "$x" ] || unexpected=yes',
        '  fi',
        'done',
        'rc=untrusted',
        'if [ "$count" -eq 0 ]; then rc=absent; elif [ "$count" -eq 1 ] && [ "$unexpected" = no ]; then rc=single_symlink; fi',
        'printf "firewall_rc=%s\\n" "$rc"',
        'printf "startup_order=NOT_PROVEN\\n"',
        f'printf "END|{PROTOCOL}\\n"',
    ]
    result='\n'.join(lines)
    if len(result.encode('utf-8'))>8500:raise AssertionError('F3 command too long')
    return result


def parse(raw):
    if not isinstance(raw,str) or len(raw)>256:raise SafetyError('F3: недопустимая длина ответа. Изменений нет.')
    lines=raw.splitlines()
    if len(lines)!=4 or lines[-1]!='END|'+PROTOCOL or lines[2]!='startup_order=NOT_PROVEN':
        raise SafetyError('F3: неверная структура ответа. Изменений нет.')
    if not lines[0].startswith('data_free_kib=') or not lines[1].startswith('firewall_rc='):
        raise SafetyError('F3: неизвестный формат ответа. Изменений нет.')
    free=lines[0].split('=',1)[1]
    if free!='unknown' and (not free.isascii() or not free.isdecimal() or len(free)>8
                             or str(int(free))!=free or int(free)>MAX_FREE_KIB):
        raise SafetyError('F3: недопустимый размер свободного места. Изменений нет.')
    rc=lines[1].split('=',1)[1]
    if rc not in ('absent','single_symlink','untrusted'):
        raise SafetyError('F3: неизвестный статус автозапуска. Изменений нет.')
    return free,rc


def inspect(session):
    # Confirm F2's root, volume and state first; no heuristic fallbacks.
    first=f2.inspect(session)
    if first.flags['root']!='yes' or first.flags['data_volume']!='ubi_rw':
        raise SafetyError('F3: точная идентичность раздела /data не подтверждена. Изменений нет.')
    try:
        rc,stdout,stderr=session.run(command(),timeout=30,limit=384)
    except Exception:
        raise SafetyError('F3: чтение дополнительных сведений не завершилось. Изменений нет.') from None
    if rc!=0 or stderr.strip():
        raise SafetyError('F3: неполный ответ о месте или автозапуске. Изменений нет.')
    free,fw=parse(stdout)
    # If the two snapshots disagree around the conservative threshold, do not
    # select the favorable value. This can mean concurrent system changes.
    if free!='unknown':
        measured='at_least_16MiB' if int(free)>=16384 else 'below_16MiB'
        if measured!=first.flags['data_room']:
            raise SafetyError('F3: место на /data изменилось между проверками. Изменений нет.')
    return Report(first,free,fw)


class Report:
    def __init__(self,readiness,free,fw):
        self.readiness=readiness;self.free=free;self.firewall_rc=fw
    def text(self,lang='ru'):
        flags=self.readiness.flags
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — detailed RU/EN persistent prerequisites (read only)',
            'protocol='+PROTOCOL,
            'state=READONLY_DETAIL_COLLECTED_NO_INSTALL_APPROVAL',
            'data_volume='+flags['data_volume'],
            'data_room_f2='+flags['data_room'],
            'data_free_kib='+self.free,
            'firewall_rc='+self.firewall_rc,
            'ssh_hook_reference='+flags['ssh_hook_reference'],
            'v10_mounts='+flags['v10_mounts'],
            'language='+flags['language'],
            'max_v10_payload_bytes='+str(MAX_PAYLOAD_BYTES),
            'max_v10_payload_is_install_size=NO',
            'boot_order=NOT_PROVEN',
            'future_boot_behavior=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'private_contents_exported=NO',''))
