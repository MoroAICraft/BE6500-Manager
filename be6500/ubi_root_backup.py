"""Fail-closed, read-only backup of the running RN02 ubi0_1 logical volume.

This captures UBI logical data, NOT physical mtd19 and NOT a NAND recovery image.
The active root is SquashFS ro; the live /data volume is NEVER opened.
Reads are repeated and independently hashed. No remote writes or UBI ioctl.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import threading
import time
from typing import Callable

from .backup import safe_backup_path
from .core import SafetyError
from .flash_health import inspect_flash_health
from .topology import Topology
from .ubi_live import inspect_live_ubi
from .ubi_root_probe import check_live, health_signature, probe_ubi_root_page

VOLUME_BYTES = 29_204_480  # RN02 ubi0_1: 230 x 126976; confirmed by owner's sysfs.
IO_BYTES = 2048
assert VOLUME_BYTES % IO_BYTES == 0
# Input-only, no user-controlled shell parts, no of=, no UBI update/ioctl.
UBI_FULL_COMMAND = 'dd if=/dev/ubi0_1 bs=2048 count=14260 2>/dev/null'
IDLE_TIMEOUT = 90.0
TOTAL_TIMEOUT = 1200.0


def parse_squashfs(header: bytes) -> int:
    """Parse public SquashFS superblock bytes_used; reject unreasonable values."""
    if len(header) < 96 or header[:4] != b'hsqs':
        raise SafetyError('Сигнатура SquashFS или заголовок повреждены.')
    block_size = struct.unpack_from('<I', header, 12)[0]
    major, minor = struct.unpack_from('<HH', header, 28)
    used = struct.unpack_from('<Q', header, 40)[0]
    if (major != 4 or minor != 0 or block_size < 4096 or block_size > 1048576 or
            block_size & (block_size-1) or used < 4096 or used > VOLUME_BYTES):
        raise SafetyError('Неожиданная версия, размер или структура SquashFS.')
    return used


def check_preflight(session, expected: Topology) -> tuple[str, ...]:
    if not isinstance(expected, Topology):
        raise SafetyError('Сначала проверьте карту MTD/UBI.')
    live = inspect_live_ubi(session, expected)
    check_live(live)
    t = live.topology if hasattr(live, 'topology') else expected
    if (t.ubi_devices != ((0, 19), (1, 23)) or
            t.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')) or
            t.type_for(19) != 'nand' or t.type_for(23) != 'nand' or
            t.type_for(25) != 'ubi'):
        raise SafetyError('MTD/UBI карта отличается от проверенной, чтение прекращено.')
    report = inspect_flash_health(session, expected)
    signature = health_signature(report)
    if signature[0] != '0' or signature[1] != '0':
        raise SafetyError('Есть исправленные биты или ошибки ECC; остановка по строгой политике.')
    return signature


def stream_ubi(session, cancel: threading.Event, on_bytes: Callable[[int], None],
               path: Path | None = None) -> tuple[str, int]:
    """Read exactly logical volume bytes; optionally save into exclusive local temp file."""
    tr = getattr(session, 'transport', None)
    if not tr or not tr.is_authenticated():
        raise SafetyError('SSH root не подтверждён.')
    if cancel.is_set():
        raise SafetyError('Отмена до чтения UBI.')
    channel = tr.open_session(timeout=10)
    digest = hashlib.sha256()
    count = 0
    prefix = bytearray()
    start = last = time.monotonic()
    output = None
    try:
        if path is not None:
            output = open(path, 'xb')
        channel.exec_command(UBI_FULL_COMMAND)
        while True:
            if cancel.is_set():
                raise SafetyError('Копирование UBI отменено.')
            if time.monotonic()-start > TOTAL_TIMEOUT or time.monotonic()-last > IDLE_TIMEOUT:
                raise SafetyError('Тайм-аут UBI, неполная копия отклонена.')
            moved = False
            if channel.recv_ready():
                block = channel.recv(65536)
                if block:
                    count += len(block)
                    if count > VOLUME_BYTES:
                        raise SafetyError('Получен избыточный объём данных UBI.')
                    if len(prefix) < 96:
                        prefix.extend(block[:96-len(prefix)])
                    digest.update(block)
                    if output is not None:
                        output.write(block)
                    on_bytes(count)
                    moved = True
            if channel.recv_stderr_ready():
                if channel.recv_stderr(4096):
                    raise SafetyError('Неожиданный вывод stderr при чтении UBI.')
            if moved:
                last=time.monotonic()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                if channel.recv_exit_status() != 0:
                    raise SafetyError('Команда чтения UBI вернула ошибку.')
                break
            if not moved:
                time.sleep(0.025)
        if count != VOLUME_BYTES:
            raise SafetyError(f'UBI: получено {count} байт вместо {VOLUME_BYTES}.')
        squashfs_used = parse_squashfs(prefix)
        if output is not None:
            output.flush()
            os.fsync(output.fileno())
        return digest.hexdigest(), squashfs_used
    finally:
        if output is not None:
            output.close()
        channel.close()


@dataclass(frozen=True)
class UbiRootBackupResult:
    folder: Path
    checksum: str
    squashfs_bytes: int
    size: int = VOLUME_BYTES


def backup_ubi_root(session, expected_topology: Topology, base: Path, ip: str,
                    cancel: threading.Event, log: Callable[[str], None],
                    progress: Callable[[int, int], None]) -> UbiRootBackupResult:
    if cancel.is_set():
        raise SafetyError('Копирование отменено.')
    before = check_preflight(session, expected_topology)
    # Two already proven 2KiB reads; the full read still has its own verification.
    probe_ubi_root_page(session, expected_topology, cancel)
    if check_preflight(session, expected_topology) != before:
        raise SafetyError('Структура или счётчики UBI изменились до чтения.')
    base = Path(base)
    base.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(base).free < VOLUME_BYTES + 128*1024*1024:
        raise SafetyError('Недостаточно свободного места на ПК.')
    folder = safe_backup_path(base, ip)
    folder.mkdir(mode=0o700)
    partial = folder / 'ubi0_1_squashfs.img.partial'
    finished = folder / 'ubi0_1_squashfs.img'
    manifest_path = folder / 'manifest.json'
    manifest_tmp = folder / 'manifest.json.partial'
    manifest = {
        'tool': 'BE6500 Root SSH Manager', 'version': '0.1.36-beta',
        'model': 'RN02', 'firmware': '1.0.64', 'created': datetime.now().isoformat(),
        'source': '/dev/ubi0_1', 'physical_parent_mtd': 19,
        'format': 'logical-ubi-volume-data', 'volume_bytes': VOLUME_BYTES,
        'contains_squashfs': True, 'squashfs_bytes_used': None,
        'oob_included': False, 'not_physical_nand_image': True,
        'not_flashable_as_is': True,
        'complete': False, 'two_full_reads_match': False, 'sha256': None,
    }
    log(f'Папка копии ubi0_1: {folder}')
    committed = False
    try:
        log('ubi0_1: первое чтение логического тома 29 204 480 байт…')
        first, used1 = stream_ubi(session, cancel, lambda n: progress(n, 2*VOLUME_BYTES), partial)
        if check_preflight(session, expected_topology) != before:
            raise SafetyError('Состояние UBI изменилось после первого чтения.')
        log('ubi0_1: второе независимое чтение (только SHA-256)…')
        second, used2 = stream_ubi(session, cancel,
                                   lambda n: progress(VOLUME_BYTES+n, 2*VOLUME_BYTES))
        if check_preflight(session, expected_topology) != before:
            raise SafetyError('Состояние UBI изменилось после второго чтения.')
        if first != second or used1 != used2:
            raise SafetyError('Два чтения логического тома не совпали.')
        if cancel.is_set():
            raise SafetyError('Копирование отменено до подтверждения.')
        local = hashlib.sha256()
        length=0
        with partial.open('rb') as f:
            while buf := f.read(1024*1024):
                local.update(buf)
                length += len(buf)
        if length != VOLUME_BYTES or local.hexdigest() != first:
            raise SafetyError('Локальный файл не прошёл проверку SHA-256 и размера.')
        # Write an explicitly incomplete manifest before moving file to final name.
        manifest_tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
        manifest_tmp.replace(manifest_path)
        partial.replace(finished)
        manifest.update(complete=True, two_full_reads_match=True,
                        sha256=first, squashfs_bytes_used=used1)
        manifest_tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
        manifest_tmp.replace(manifest_path)
        committed = True
        progress(2*VOLUME_BYTES, 2*VOLUME_BYTES)
        log('ubi0_1: логический том сохранён; два полных чтения и локальная SHA-256 совпали.')
        log('ВАЖНО: это копия UBI-тома SquashFS, НЕ полный физический NAND-образ mtd19.')
        return UbiRootBackupResult(folder, first, used1, VOLUME_BYTES)
    finally:
        partial.unlink(missing_ok=True)
        manifest_tmp.unlink(missing_ok=True)
        if not committed:
            finished.unlink(missing_ok=True)
            # Keep explicit incomplete state for audit; never claim success on failure.
            try:
                manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
            except OSError:
                pass
