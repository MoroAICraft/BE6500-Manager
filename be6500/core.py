"""Pure, testable functions. No network or changes to the router."""
from __future__ import annotations
import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass

HARDWARE = 'RN02'
FIRMWARE = '1.0.64'
SALT = '6d2df50a-250f-4a30-a5e6-d44fb0960aa0'  # legacy SN containing /
SALT_NO_SLASH = 'A2E371B0-B34B-48A5-8C40-A7133F3B5D88'  # published BE6500 variant
LAN_NETS = [ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
MTD_RE = re.compile(r'^mtd(\d+):\s*([a-fA-F0-9]+)\s+([a-fA-F0-9]+)\s+"([^"]{1,100})"$', re.M)

class SafetyError(Exception):
    """A fail-closed, user-displayable safety blocker."""

@dataclass(frozen=True)
class Identity:
    hardware: str
    firmware: str

@dataclass(frozen=True)
class Partition:
    number: int
    size: int
    erase_size: int
    name: str


def validate_target(raw: str) -> str:
    """Only literal RFC1918 IPv4; never DNS, internet, loopback, link-local, IPv6."""
    raw = raw.strip()
    try:
        address = ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError:
        raise SafetyError('Введите числовой IPv4-адрес, например 192.168.31.1.') from None
    if not any(address in net for net in LAN_NETS):
        raise SafetyError('Разрешён только частный IPv4-адрес локальной сети (RFC1918).')
    return str(address)


def root_password(sn: str) -> str:
    if not sn or sn.strip() != sn or len(sn) > 100 or not re.fullmatch(r'[A-Za-z0-9/_-]+', sn):
        raise SafetyError('Проверьте SN: только латинские буквы, цифры, /, _ и -; без пробелов.')
    salt = SALT if '/' in sn else SALT_NO_SLASH
    return hashlib.md5((sn + salt).encode('utf-8')).hexdigest()[:8]


def _field(html: str, *names: str) -> str:
    for name in names:
        match = re.search(r'(?i)(?:\b|["\'])'+re.escape(name)+r'["\']?\s*[:=]\s*["\']([^"\']+)["\']', html)
        if match:
            return match.group(1).strip()
    return ''


def parse_web_identity(html: str) -> Identity:
    return Identity(
        _field(html, 'hardware', 'hardwareVersion').upper(),
        _field(html, 'romVersion').strip(),
    )


def strict_identity(identity: Identity) -> None:
    if identity.hardware != HARDWARE or identity.firmware != FIRMWARE:
        raise SafetyError(
            'Операция заблокирована: требуется RN02 / 1.0.64, '
            f'определено: {identity.hardware or "неизвестно"} / {identity.firmware or "неизвестно"}.'
        )


def parse_mtd(text: str) -> list[Partition]:
    # All partition-looking lines must parse. Silently skipping a malformed line
    # could otherwise create an incomplete "successful" backup inventory.
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    candidates = [line for line in lines if line.startswith('mtd')]
    matches = [MTD_RE.fullmatch(line) for line in candidates]
    if not candidates or any(match is None for match in matches):
        raise SafetyError('Таблица /proc/mtd содержит неполные или неизвестные строки.')
    parts = [Partition(int(m.group(1)), int(m.group(2), 16),
                       int(m.group(3), 16), m.group(4)) for m in matches]
    if len(parts) > 100 or len({p.number for p in parts}) != len(parts):
        raise SafetyError('Невозможно достоверно определить разделы по /proc/mtd.')
    if any(p.size <= 0 or p.erase_size <= 0 or p.size > 2 * 1024**3 for p in parts):
        raise SafetyError('Обнаружены недопустимые размеры разделов; копирование заблокировано.')
    return parts


def local_ip_for(target: str) -> str:
    """OS-selected outgoing IPv4 for a single target, without sending a UDP packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((target, 9))
        ip = s.getsockname()[0]
    if not any(ipaddress.IPv4Address(ip) in n for n in LAN_NETS):
        raise SafetyError('Не найден подходящий локальный интерфейс для обратного подключения.')
    return ip


def ssh_identity(text: str) -> Identity:
    """Extract *explicit* model/firmware fields only; do not guess from kernel version."""
    hw = re.search(r'(?im)^(?:HARDWARE|MODEL|DEVICE_MODEL)\s*=\s*["\']?(RN02)["\']?\s*$', text)
    rom = re.search(r'(?im)^(?:ROMVERSION|ROM_VERSION|FIRMWARE_VERSION)\s*=\s*["\']?([\w.]+)["\']?\s*$', text)
    return Identity(hw.group(1).upper() if hw else '', rom.group(1) if rom else '')
