"""One-page read-only NAND trial for the witnessed RN02 / 1.0.64 topology.

This DOES read the first 2048 bytes of inactive mtd20 twice through nanddump,
with ECC enabled and OOB omitted. No data is saved to disk or displayed.
It is intentionally NOT a backup and does not unlock large exports.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import threading
import time

from .core import SafetyError
from .nand_capabilities import inspect_nand_capabilities
from .topology import Topology

PAGE_SIZE = 2048
# Exact, fixed command, never assembled from user-provided data. stdout is
# binary and must be exactly one page; --quiet ensures no progress is mixed in.
# Do NOT use --noecc, --oob, --bb=skipbad or a write-capable utility.
PAGE_READ_COMMAND = 'nanddump --bb=padbad --omitoob --length=2048 --quiet /dev/mtd20'
FIELD_NAMES = ('size','erasesize','writesize','oobsize','bad_blocks','ecc_failures','corrected_bits')
NAND_STATS_COMMAND = r"""if [ ! -c /dev/mtd20 ]; then exit 1; fi
printf 'START|1\n'
for key in size erasesize writesize oobsize bad_blocks ecc_failures corrected_bits; do
 if [ ! -r /sys/class/mtd/mtd20/$key ]; then exit 2; fi
 value=$(cat /sys/class/mtd/mtd20/$key 2>/dev/null) || exit 3
 printf 'F|%s|%s\n' "$key" "$value"
done
printf 'END|1\n' """


def parse_stats(raw: str) -> dict[str,int]:
    if not isinstance(raw,str) or len(raw)>600 or '\x00' in raw:
        raise SafetyError('Некорректные атрибуты mtd20.')
    lines=raw.splitlines()
    if len(lines)!=len(FIELD_NAMES)+2 or lines[0]!='START|1' or lines[-1]!='END|1':
        raise SafetyError('Атрибуты mtd20 получены не полностью.')
    result={}
    for key,line in zip(FIELD_NAMES,lines[1:-1]):
        values=line.split('|')
        if len(values)!=3 or values[:2]!=['F',key] or not re.fullmatch(r'(0|[1-9][0-9]{0,11})',values[2]):
            raise SafetyError('Невозможно проверить NAND-геометрию или счётчики ошибок.')
        result[key]=int(values[2])
    if (result['size']!=44040192 or result['erasesize']!=131072 or
            result['writesize']!=PAGE_SIZE or result['oobsize']!=64 or
            result['bad_blocks']!=0 or result['ecc_failures']!=0):
        raise SafetyError('Геометрия mtd20 изменилась или обнаружены ошибки; проба отменена.')
    return result


def read_stats(session) -> dict[str,int]:
    rc,out,err=session.run(NAND_STATS_COMMAND,timeout=15,limit=800)
    if rc!=0 or err.strip():
        raise SafetyError('Не удалось проверить параметры mtd20 перед чтением.')
    return parse_stats(out)


def read_one_page(session,cancel:threading.Event) -> bytes:
    transport=getattr(session,'transport',None)
    if transport is None or not transport.is_authenticated():
        raise SafetyError('SSH root не подтверждён, проба запрещена.')
    if cancel.is_set():
        raise SafetyError('Проба отменена.')
    channel=transport.open_session(timeout=10)
    result=bytearray()
    stderr=bytearray()
    last=time.monotonic()
    try:
        channel.exec_command(PAGE_READ_COMMAND)
        while True:
            if cancel.is_set():
                raise SafetyError('Проба NAND отменена.')
            moved=False
            if channel.recv_ready():
                chunk=channel.recv(4096)
                if chunk:
                    result.extend(chunk)
                    if len(result)>PAGE_SIZE:
                        raise SafetyError('nanddump передал больше одной страницы. Проба остановлена.')
                    moved=True
            if channel.recv_stderr_ready():
                chunk=channel.recv_stderr(1024)
                if chunk:
                    stderr.extend(chunk)
                    if len(stderr)>2048:
                        raise SafetyError('Слишком большой диагностический вывод nanddump.')
                    moved=True
            if moved:
                last=time.monotonic()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                code=channel.recv_exit_status()
                if code!=0 or stderr:
                    raise SafetyError('nanddump сообщил об ошибке или предупреждении; результат отклонён.')
                break
            if time.monotonic()-last>30:
                raise SafetyError('Тайм-аут пробного чтения NAND.')
            if not moved:
                time.sleep(0.03)
        if len(result)!=PAGE_SIZE:
            raise SafetyError(f'nanddump вернул {len(result)} байт вместо 2048; проба не пройдена.')
        return bytes(result)
    finally:
        channel.close()


@dataclass(frozen=True)
class PageProbeReport:
    bytes_per_read:int=PAGE_SIZE
    passes:int=2
    def lines(self)->list[str]:
        return [
            'Xiaomi BE6500 RN02 / 1.0.64 — пробное чтение mtd20 (NAND)',
            'ТОЛЬКО ЧТЕНИЕ: первая страница (2048 байт) rootfs_1 считана дважды.',
            'nanddump: --bb=padbad --omitoob --length=2048 --quiet /dev/mtd20',
            'Штатная коррекция ECC включена; OOB не передавалась.',
            'Обе операции nanddump завершились успешно, размер и содержимое совпали.',
            'Счётчики неисправимых ECC и исправленных битов не увеличились.',
            'Данные страниц НЕ сохранялись на диск и НЕ выводились в отчёт.',
            'Не создавался образ NAND, не проверена читаемость остальных 42 МиБ.',
            'Никаких записей, attach/detach UBI, смены слота или перезагрузки.',
            'Копирование rootfs/rootfs_1/overlay/crash ПО-ПРЕЖНЕМУ заблокировано.',
        ]


def probe_mtd20_page(session,expected_topology:Topology,cancel:threading.Event)->PageProbeReport:
    if cancel.is_set():
        raise SafetyError('Проба отменена до проверки роутера.')
    # Includes root UID, MTD/UBI, mount use, installed tools and help checks.
    capabilities=inspect_nand_capabilities(session,expected_topology)
    if capabilities.help_status!='available' or any(dict(capabilities.options).get(k)!='seen'
                  for k in ('bb','omitoob','length')):
        raise SafetyError('Нужные параметры nanddump не подтверждены справкой.')
    if not dict(capabilities.tools.devices).get('mtd20'):
        raise SafetyError('Символьное устройство /dev/mtd20 не подтверждено.')
    mounts=capabilities.tools.mounts
    if any(parent==20 for _,parent in mounts.topology.ubi_devices):
        raise SafetyError('mtd20 подключён к UBI. Пробное чтение запрещено.')
    if dict(mounts.direct_mtd).get(20) or any(source=='mtd20' for _,_,source in mounts.mounts):
        raise SafetyError('mtd20 обнаружен в монтированиях. Чтение запрещено.')
    before=read_stats(session)
    page1=read_one_page(session,cancel)
    page2=read_one_page(session,cancel)
    after=read_stats(session)
    if (after['ecc_failures']!=before['ecc_failures'] or
            after['bad_blocks']!=before['bad_blocks'] or
            after['corrected_bits']!=before['corrected_bits']):
        raise SafetyError('Счётчики ECC/плохих блоков изменились; проба не признана успешной.')
    if hashlib.sha256(page1).digest()!=hashlib.sha256(page2).digest():
        raise SafetyError('Два чтения страницы mtd20 различаются; проба не пройдена.')
    return PageProbeReport()
