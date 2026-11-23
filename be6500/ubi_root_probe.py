"""Fail-closed two-page *logical UBI volume* probe for running SquashFS.

Only /dev/ubi0_1 is opened for two read operations, 2048 bytes each.
The bytes stay in process RAM and are never written to disk or logged.
No UBI mutation, MTD access, filesystem remount or boot flag operations.

This is NOT a consistent NAND snapshot or a backup. A read may trigger
internal UBI/ECC maintenance; we do not claim that the kernel cannot write.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import threading
import time
from .core import SafetyError
from .topology import Topology
from .ubi_live import inspect_live_ubi
from .flash_health import inspect_flash_health

PAGE_BYTES = 2048
# Fixed, shell-quoted-free, input-only dd command; no of= and no output files.
# stderr is discarded because busybox dd prints only record counts there.
UBI_PAGE_COMMAND = 'dd if=/dev/ubi0_1 bs=2048 count=1 2>/dev/null'

@dataclass(frozen=True)
class UbiRootProbeReport:
    def lines(self) -> list[str]:
        return [
            'Xiaomi BE6500 RN02 / MiWiFi 1.0.64 — проба логического UBI-тома rootfs',
            'ТОЛЬКО ЧТЕНИЕ: /dev/ubi0_1, дважды по 2048 байт (всего 4096 байт).',
            'Перед пробой подтверждены ubi0 → mtd19 и /: squashfs, ubi0_1, ro.',
            'Чтение через UBI-символьное устройство, а НЕ сырой NAND-дамп mtd19.',
            'Два чтения завершились успешно: размер, сигнатура SquashFS и SHA-256 совпали.',
            'Параметры UBI и счётчики ECC не изменились при проверке.',
            'Данные страниц были переданы только в оперативную память, не записаны на диск и не выведены в отчёт.',
            'Остальные данные тома НЕ проверены. Копия rootfs НЕ создавалась.',
            'Физический mtd19 и работающий rw-том /data (ubi1_1) НЕ открывались.',
            'Команд записи, remount, sync, attach/detach UBI и перезагрузки нет.',
            'Внутреннее фоновое обслуживание UBI полностью исключить нельзя.',
            'Резервирование mtd19/mtd23 по-прежнему не разрешено.',
        ]


def check_live(live):
    if dict((target, (fs, src, mode)) for target, fs, src, mode in live.mounts) != {
            'root': ('squashfs', 'ubi0_1', 'ro'),
            'data': ('ubifs', 'ubi1_1', 'rw')}:
        raise SafetyError('Монтирование rootfs или /data отличается от подтверждённой карты.')
    if dict(live.devices).get('ubi0_1') != 'char':
        raise SafetyError('/dev/ubi0_1 не подтверждён как символьное устройство.')


def health_signature(report) -> tuple[str,...]:
    m = {(n,k): v for n,k,v in report.mtd}
    u = {(n,k): v for n,k,v in report.ubi}
    v = {(n,i,k): val for n,i,k,val in report.volumes}
    # Strictly require attributes already observed on the real RN02.
    required = ((m,(19,'size'),'44040192'),
                (m,(19,'erasesize'),'131072'),
                (m,(19,'writesize'),'2048'),
                (m,(19,'bad_blocks'),'0'),
                (m,(19,'ecc_failures'),'0'),
                (u,(0,'mtd_num'),'19'),
                (u,(0,'bad_peb_count'),'0'),
                (u,(0,'ro_mode'),'0'),
                (v,(0,1,'name'),'ubi_rootfs'),
                (v,(0,1,'type'),'dynamic'),
                (v,(0,1,'reserved_ebs'),'230'),
                (v,(0,1,'usable_eb_size'),'126976'),
                (v,(0,1,'data_bytes'),'29204480'),
                (v,(0,1,'corrupted'),'0'),
                (v,(0,1,'upd_marker'),'0'))
    for group, key, val in required:
        if group.get(key) != val:
            raise SafetyError('Геометрия или состояние активного ubi0_1 не подтверждены; проба отменена.')
    corrected = m.get((19,'corrected_bits'))
    if corrected is None or not corrected.isdecimal():
        raise SafetyError('Счётчик ECC corrected_bits недоступен.')
    return (corrected, m[(19,'ecc_failures')], m[(19,'bad_blocks')],
            u[(0,'bad_peb_count')],v[(0,1,'corrupted')],v[(0,1,'upd_marker')])


def read_ubi_page(session, cancel: threading.Event) -> bytes:
    transport = getattr(session, 'transport', None)
    if not transport or not transport.is_authenticated():
        raise SafetyError('SSH root не подтверждён.')
    if cancel.is_set():
        raise SafetyError('Пробное чтение отменено.')
    channel = transport.open_session(timeout=10)
    data = bytearray()
    last = time.monotonic()
    try:
        channel.exec_command(UBI_PAGE_COMMAND)
        while True:
            if cancel.is_set():
                raise SafetyError('Пробное чтение отменено.')
            moved = False
            if channel.recv_ready():
                chunk = channel.recv(4096)
                if chunk:
                    data.extend(chunk)
                    if len(data) > PAGE_BYTES:
                        raise SafetyError('UBI передал лишние данные; проба остановлена.')
                    moved=True
            if channel.recv_stderr_ready():
                # No raw stderr disclosure; any unexpected stderr is a failure.
                if channel.recv_stderr(1024):
                    raise SafetyError('Неожиданный вывод при чтении UBI.')
            if moved:
                last=time.monotonic()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                if channel.recv_exit_status() != 0:
                    raise SafetyError('Чтение UBI завершилось с ошибкой (возможен EBUSY).')
                break
            if time.monotonic()-last > 25:
                raise SafetyError('Тайм-аут чтения UBI; проба не пройдена.')
            if not moved:
                time.sleep(0.03)
        if len(data) != PAGE_BYTES:
            raise SafetyError('Вместо одной страницы получен неполный объём.')
        return bytes(data)
    finally:
        channel.close()


def probe_ubi_root_page(session, expected_topology: Topology,
                        cancel: threading.Event) -> UbiRootProbeReport:
    if cancel.is_set():
        raise SafetyError('Проба отменена.')
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте MTD/UBI.')
    live = inspect_live_ubi(session, expected_topology)
    check_live(live)
    before = health_signature(inspect_flash_health(session, expected_topology))
    if cancel.is_set():
        raise SafetyError('Проба отменена.')
    first = read_ubi_page(session, cancel)
    second = read_ubi_page(session, cancel)
    # squashfs is little-endian on RN02: magic 0x73717368 => b'hsqs'.
    if first[:4] != b'hsqs' or second[:4] != b'hsqs':
        raise SafetyError('Сигнатура SquashFS не подтверждена, полное чтение запрещено.')
    if hashlib.sha256(first).digest() != hashlib.sha256(second).digest():
        raise SafetyError('Два чтения логического тома UBI не совпали.')
    if health_signature(inspect_flash_health(session, expected_topology)) != before:
        raise SafetyError('Состояние ECC/UBI изменилось во время проверки.')
    check_live(inspect_live_ubi(session, expected_topology))
    return UbiRootProbeReport()
