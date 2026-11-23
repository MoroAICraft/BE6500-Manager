"""Conservative read-only logical MTD export over an authenticated SSH session.

No router writes. This is NOT a restorable raw NAND dump with OOB/ECC, nor an
assurance that all unique calibration data has been identified by its name.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from .core import SafetyError, parse_mtd, Partition

MAX_TOTAL = 8 * 1024**3
CRITICAL_NAMES = ('art', 'bdata', 'factory', 'caldata', 'eeprom', 'nvram', 'boarddata', 'wifi_cal')
REQUIRED_RN02_NAMES = ('art', 'bdata')


def canonical_partition_name(raw: str) -> str:
    """Normalize the Qualcomm NAND prefix, for example '0:ART' -> 'art'.

    The prefix is a flash-controller identifier, not part of the partition's
    logical name. Do not strip arbitrary prefixes or accept substring matches.
    """
    return re.sub(r'^\d+:', '', raw.strip()).casefold()


def is_critical(part: Partition) -> bool:
    """Name-based heuristic, not proof that all calibration partitions are found."""
    name = canonical_partition_name(part.name)
    return any(name == word or name.startswith(word + '_') for word in CRITICAL_NAMES)


@dataclass(frozen=True)
class BackupPlan:
    partitions: tuple[Partition, ...]
    layout_fingerprint: str
    critical: tuple[Partition, ...]
    total_bytes: int

    def selected(self, scope: str) -> tuple[Partition, ...]:
        if scope not in ('all', 'critical'):
            raise SafetyError('Неизвестный режим копирования. Операция запрещена.')
        # RN02 / MiWiFi 1.0.64: ART and bdata must BOTH be available, each
        # exactly once. An incomplete factory-data backup must never be shown
        # as successfully finished. This also guards the full-export mode.
        names = [canonical_partition_name(p.name) for p in self.partitions]
        missing = [name for name in REQUIRED_RN02_NAMES if names.count(name) != 1]
        if missing:
            raise SafetyError('Критические разделы не распознаны однозначно: '
                              + ', '.join(missing) + '. Для RN02 нужны ART и bdata; '
                              'копирование заблокировано, проверьте /proc/mtd.')
        if scope == 'all':
            return self.partitions
        return self.critical


def _fingerprint(parts: tuple[Partition, ...]) -> str:
    body = '\n'.join(f'{p.number}:{p.size}:{p.erase_size}:{p.name}' for p in parts)
    return hashlib.sha256(body.encode('utf-8')).hexdigest()


def inspect_backup(session) -> BackupPlan:
    """Read-only preflight: root UID and exact partition inventory; no files created."""
    rc, uid, _ = session.run('id -u', timeout=10)
    if rc != 0 or uid.strip() != '0':
        raise SafetyError('SSH больше не подтверждает UID 0. Копирование заблокировано.')
    rc, text, _ = session.run('cat /proc/mtd', timeout=10)
    if rc != 0:
        raise SafetyError('Не удалось прочитать /proc/mtd; копирование запрещено.')
    parts = tuple(parse_mtd(text))
    total = sum(p.size for p in parts)
    if total > MAX_TOTAL:
        raise SafetyError('Общий объём разделов превышает безопасный лимит 8 ГиБ.')
    return BackupPlan(parts, _fingerprint(parts), tuple(p for p in parts if is_critical(p)), total)


def safe_backup_path(base: Path, ip: str) -> Path:
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    path = base / f'BE6500_{ip.replace(".", "-")}_{stamp}'
    suffix = 1
    while path.exists():
        path = base / f'BE6500_{ip.replace(".", "-")}_{stamp}_{suffix}'
        suffix += 1
    return path


def stream_partition(session, part: Partition, path: Path,
                     cancel: threading.Event, on_bytes: Callable[[int], None]):
    """Read only /dev/mtdblockN, bounded length; verify remote exit + file length."""
    tr = session.transport
    if not tr or not tr.is_authenticated():
        raise SafetyError('SSH не авторизован; копирование не начато.')
    channel = tr.open_session(timeout=10)
    digest = hashlib.sha256()
    total = 0
    err = bytearray()
    last_movement = time.monotonic()
    try:
        # Whitelist the number from a parsed /proc/mtd inventory, not user input.
        if not 0 <= part.number <= 999:
            raise SafetyError('Недопустимый номер раздела.')
        channel.exec_command(f'dd if=/dev/mtdblock{part.number} bs=65536')
        with open(path, 'xb') as out:
            while True:
                if cancel.is_set():
                    raise SafetyError('Операция отменена. Неполный файл будет удалён.')
                moved = False
                if channel.recv_ready():
                    block = channel.recv(65536)
                    if block:
                        total += len(block)
                        if total > part.size:
                            raise SafetyError('Роутер прислал больше данных, чем размер раздела. Остановка.')
                        out.write(block)
                        digest.update(block)
                        on_bytes(total)
                        moved = True
                if channel.recv_stderr_ready():
                    err += channel.recv_stderr(8192)
                    if len(err) > 65536:
                        raise SafetyError('Слишком большой диагностический вывод dd.')
                    moved = True
                if moved:
                    last_movement = time.monotonic()
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    code = channel.recv_exit_status()
                    if code != 0:
                        raise SafetyError(f'Ошибка чтения раздела mtd{part.number} (код {code}).')
                    break
                if time.monotonic() - last_movement > 60:
                    raise SafetyError(f'Роутер перестал передавать mtd{part.number}.')
                if not moved:
                    time.sleep(0.04)
            out.flush()
            os.fsync(out.fileno())
        if total != part.size:
            raise SafetyError(f'mtd{part.number}: получено {total} из {part.size} байт.')
        return digest.hexdigest()
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    finally:
        channel.close()


def remote_sha256(session, part: Partition) -> str | None:
    # Optional secondary read on the router. It may not be supported by BusyBox.
    timeout = max(45, min(600, part.size / 1024**2 * 3))
    rc, stdout, _ = session.run(f'sha256sum /dev/mtdblock{part.number}', timeout=timeout)
    if rc != 0:
        return None
    match = re.match(r'^([a-fA-F0-9]{64})\s+', stdout)
    return match.group(1).lower() if match else None


def backup_all(session, base: Path, ip: str, cancel: threading.Event,
               log: Callable[[str], None], progress: Callable[[int, int], None],
               *, scope: str = 'critical', expected_layout: str | None = None,
               expected_topology=None) -> Path:
    """Export selected logical partitions only after fresh root/layout preflight.

    For critical and explicitly approved MIBIB/SBL1/BOOTCONFIG/QSEE/DEVCFG/TME/CDT/APPSBLENV/APPSBL/TRAINING/LICENSE exports,
    a matching remote SHA256 is mandatory for every exported part.
    For other partitions, lack of remote sha256 is reported as an incomplete check.
    """
    if scope == 'all':
        raise SafetyError('Копирование всех разделов временно заблокировано: сначала необходимо изучить UBI.')
    if cancel.is_set():
        raise SafetyError('Операция отменена до начала копирования.')
    if scope in ('mibib', 'sbl1', 'bootconfig', 'qsee', 'devcfg', 'tme', 'cdt', 'appsblenv', 'appsbl', 'training', 'license'):
        # A fresh root/layout/sysfs inspection occurs before creating any files.
        # No UBI attach/detach and no data read during this preflight.
        if expected_layout is None or expected_topology is None:
            raise SafetyError('Сначала выполните проверку карты MTD и структуры UBI.')
        if expected_topology.plan.layout_fingerprint != expected_layout:
            raise SafetyError('Предварительные сведения MTD/UBI относятся к другой карте разделов.')
        if scope == 'mibib':
            expected_topology.select_mibib()
        elif scope == 'sbl1':
            expected_topology.select_sbl1_pair()
        elif scope == 'bootconfig':
            expected_topology.select_bootconfig_pair()
        elif scope == 'qsee':
            expected_topology.select_qsee_pair()
        elif scope == 'devcfg':
            expected_topology.select_devcfg_pair()
        elif scope == 'tme':
            expected_topology.select_tme_pair()
        elif scope == 'cdt':
            expected_topology.select_cdt_pair()
        elif scope == 'appsblenv':
            expected_topology.select_appsblenv()
        elif scope == 'appsbl':
            expected_topology.select_appsbl_pair()
        elif scope == 'training':
            expected_topology.select_training()
        else:
            expected_topology.select_license()
        from .topology import inspect_topology
        fresh = inspect_topology(session, expected_layout)
        if (fresh.mtd_types != expected_topology.mtd_types or
                fresh.ubi_devices != expected_topology.ubi_devices or
                fresh.ubi_volumes != expected_topology.ubi_volumes):
            raise SafetyError('Типы MTD или карта UBI изменились после диагностики. Копирование остановлено.')
        chosen = ((fresh.select_mibib(),) if scope == 'mibib'
                  else fresh.select_sbl1_pair() if scope == 'sbl1'
                  else fresh.select_bootconfig_pair() if scope == 'bootconfig'
                  else fresh.select_qsee_pair() if scope == 'qsee'
                  else fresh.select_devcfg_pair() if scope == 'devcfg'
                  else fresh.select_tme_pair() if scope == 'tme'
                  else fresh.select_cdt_pair() if scope == 'cdt'
                  else (fresh.select_appsblenv(),) if scope == 'appsblenv'
                  else fresh.select_appsbl_pair() if scope == 'appsbl'
                  else (fresh.select_training(),) if scope == 'training'
                  else (fresh.select_license(),))
        plan = fresh.plan
    else:
        plan = inspect_backup(session)
        if expected_layout is not None and expected_layout != plan.layout_fingerprint:
            raise SafetyError('Карта разделов изменилась после предварительной проверки. Копирование остановлено.')
        chosen = plan.selected(scope)
    total = sum(p.size for p in chosen)
    if not chosen or total <= 0:
        raise SafetyError('Нечего копировать.')
    base.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(base).free
    if free < total + max(128*1024**2, total//10):
        raise SafetyError('Недостаточно места на диске для копий и запаса 10%.')
    output = safe_backup_path(base, ip)
    output.mkdir(mode=0o700)
    manifest = {
        'tool':'BE6500 Root SSH Manager', 'format':'logical-mtdblock-read-only',
        'note':'Not a validated raw NAND restoration image (no OOB/ECC)',
        'model':'RN02', 'firmware':'1.0.64', 'ip':ip,
        'layout_sha256':plan.layout_fingerprint, 'scope':scope,
        'inventory_count':len(plan.partitions), 'selected_count':len(chosen),
        'mibib_verified_physical_nand':scope == 'mibib',
        'sbl1_pair_verified_physical_nand':scope == 'sbl1',
        'bootconfig_pair_verified_physical_nand':scope == 'bootconfig',
        'qsee_pair_verified_physical_nand':scope == 'qsee',
        'devcfg_pair_verified_physical_nand':scope == 'devcfg',
        'tme_pair_verified_physical_nand':scope == 'tme',
        'cdt_pair_verified_physical_nand':scope == 'cdt',
        'appsblenv_verified_physical_nand':scope == 'appsblenv',
        'appsbl_pair_verified_physical_nand':scope == 'appsbl',
        'training_verified_physical_nand':scope == 'training',
        'license_verified_physical_nand':scope == 'license',
        'created':datetime.now().isoformat(), 'complete':False,
        'all_remote_sha256_verified':False, 'partitions':[],
    }
    completed = 0
    verified_all = True
    log(f'Папка копий: {output}')
    try:
        for part in chosen:
            if cancel.is_set():
                raise SafetyError('Операция отменена.')
            log(f'Читаем mtd{part.number} ({part.name}): {part.size:,} байт')
            name = f'mtd{part.number:02d}.bin'
            tmp = output / (name + '.partial')
            local_sum = stream_partition(session, part, tmp, cancel,
                          lambda n, done=completed: progress(done + n, total))
            try:
                compare_sum = remote_sha256(session, part)
            except (SafetyError, OSError):
                compare_sum = None
            if compare_sum and compare_sum != local_sum:
                tmp.unlink(missing_ok=True)
                raise SafetyError(f'mtd{part.number}: SHA-256 на роутере и ПК не совпадают.')
            if not compare_sum:
                verified_all = False
                if is_critical(part) or scope in ('mibib', 'sbl1', 'bootconfig', 'qsee', 'devcfg', 'tme', 'cdt', 'appsblenv', 'appsbl', 'training', 'license'):
                    tmp.unlink(missing_ok=True)
                    raise SafetyError(f'mtd{part.number}: контрольную сумму на роутере получить не удалось. '
                                      'Критический раздел не помечен проверенным; операция остановлена.')
            tmp.rename(output / name)
            state = 'remote_sha256_match' if compare_sum else 'size_and_local_sha256_only'
            manifest['partitions'].append({
                'index':part.number,'name':part.name,
                'size':part.size,'erase_size':part.erase_size,'file':name,
                'sha256':local_sum,'verification':state,'critical':is_critical(part),
            })
            completed += part.size
            progress(completed,total)
            log(f'mtd{part.number}: сохранён; ' +
                ('SHA-256 совпадает с роутером' if compare_sum else 'только локальная SHA-256'))
        manifest['complete'] = True
        manifest['all_remote_sha256_verified'] = verified_all
        return output
    finally:
        # A checksum failure can happen after a successful stream: never leave a
        # seemingly usable .partial file in the newly created backup folder.
        for partial in output.glob('mtd*.bin.partial'):
            partial.unlink(missing_ok=True)
        # A failed or cancelled export is NOT a success, but its manifest documents
        # already completed files and explicitly marks the set incomplete.
        (output / 'manifest.json').write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
        if os.name == 'posix':
            os.chmod(output / 'manifest.json', 0o600)
