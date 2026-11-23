"""Conservative SSH client with host-key pinning and password/public-key auth.

Host keys are never auto-accepted when changed. The FIRST fingerprint must be
explicitly accepted by the owner (TOFU). Nothing in this file writes to router.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Callable
from .core import SafetyError, validate_target, ssh_identity, strict_identity, HARDWARE, FIRMWARE


def config_dir() -> Path:
    if sys.platform == 'win32':
        parent = Path(os.environ.get('LOCALAPPDATA') or Path.home())
        return parent / 'BE6500-Manager'
    return Path.home() / '.config' / 'BE6500-Manager'

class HostKeyStore:
    def __init__(self, filename: Path | None = None):
        self.filename = filename or (config_dir() / 'hostkeys.json')

    def _read(self) -> dict:
        if not self.filename.exists():
            return {}
        try:
            obj = json.loads(self.filename.read_text(encoding='utf-8'))
            if not isinstance(obj, dict):
                raise ValueError('invalid structure')
            return obj
        except (OSError, ValueError) as exc:
            raise SafetyError('Хранилище ключей SSH повреждено или недоступно; подключение остановлено.') from None

    def known(self, ip: str) -> str | None:
        return self._read().get(validate_target(ip))

    def forget_for_owner(self, ip: str):
        """Deliberate local trust reset; UI must verify model/firmware and owner consent."""
        ip = validate_target(ip)
        data = self._read()
        if ip not in data:
            return
        del data[ip]
        self.filename.parent.mkdir(parents=True, exist_ok=True)
        temp = self.filename.with_suffix('.tmp')
        with open(temp, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
        if os.name == 'posix':
            os.chmod(temp, 0o600)
        os.replace(temp, self.filename)

    def pin(self, ip: str, fingerprint: str):
        ip = validate_target(ip)
        data = self._read()
        if ip in data and data[ip] != fingerprint:
            raise SafetyError('Отпечаток SSH host key изменился. Обновление доверия запрещено.')
        data[ip] = fingerprint
        self.filename.parent.mkdir(parents=True, exist_ok=True)
        temp = self.filename.with_suffix('.tmp')
        try:
            with open(temp, 'w', encoding='utf-8') as stream:
                json.dump(data, stream, ensure_ascii=False, indent=2)
            if os.name == 'posix':
                os.chmod(temp, 0o600)
            os.replace(temp, self.filename)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def fingerprint(keybytes: bytes) -> str:
    return 'SHA256:' + base64.b64encode(hashlib.sha256(keybytes).digest()).decode('ascii').rstrip('=')


def explain_ssh_failure(exc: BaseException, phase: str, paramiko) -> str:
    """User-visible failure category. Never put raw errors or passwords into logs."""
    if isinstance(exc, paramiko.BadAuthenticationType):
        return ('SSH-сервер отвечает, но не разрешает выбранный способ входа root по паролю. '
                'Ничего на роутере не изменено.')
    if isinstance(exc, paramiko.AuthenticationException):
        return ('SSH-соединение установлено, но сервер отклонил авторизацию root. '
                'Проверьте полный SN с наклейки или выберите ввод уже изменённого root-пароля. '
                'Не повторяйте попытки с неподтверждёнными паролями.')
    if isinstance(exc, paramiko.ssh_exception.IncompatiblePeer):
        detail = str(exc).lower()
        if 'host key' in detail:
            label = 'алгоритма ключа SSH-сервера'
        elif 'kex' in detail or 'key exchange' in detail:
            label = 'алгоритма обмена ключами'
        elif 'cipher' in detail:
            label = 'шифра канала'
        else:
            label = 'алгоритмов SSH'
        return (f'SSH: несовместимость {label} с установленным сервером (этап согласования). '
                'Пароль не проверялся. Не меняйте настройки роутера.')
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return f'SSH: тайм-аут на этапе «{phase}». Доступность порта 22 не означает работающий SSH.'
    if isinstance(exc, ConnectionRefusedError):
        return 'SSH: порт 22 отверг подключение. Возможно, служба перестала работать.'
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, EOFError)):
        return f'SSH: соединение сброшено/закрыто на этапе «{phase}». Пароль мог не проверяться.'
    if isinstance(exc, paramiko.ssh_exception.SSHException):
        if 'banner' in str(exc).lower():
            return 'SSH: сервер не передал корректное SSH-приветствие. Открытый порт 22 не подтверждает SSH.'
        return f'SSH: ошибка протокола на этапе «{phase}». Проверьте совместимость старого Dropbear.'
    if isinstance(exc, OSError):
        return f'SSH: сетевая ошибка на этапе «{phase}» (без изменений на роутере).'
    # Never present arbitrary exception text: it can contain implementation details.
    return f'SSH: внутренняя ошибка клиента на этапе «{phase}». Сбой зафиксирован без раскрытия пароля.'

class SSHSession:
    def __init__(self, ip: str, password: str, trust_first: Callable[[str, str], bool],
                 store: HostKeyStore | None = None, *, pkey=None, legacy_rsa_signature: bool = False):
        self.ip = validate_target(ip)
        self.password = password
        self.trust_first = trust_first
        self.store = store or HostKeyStore()
        self.transport = None
        self.new_fingerprint = None
        self.verified = False
        self.pkey = pkey
        self.legacy_rsa_signature = legacy_rsa_signature

    def connect(self):
        try:
            import paramiko
        except ImportError:
            raise SafetyError('Не установлен Paramiko. Запустите установку из requirements.txt.') from None
        if self.legacy_rsa_signature and (self.pkey is None or self.pkey.get_name() != 'ssh-rsa'):
            raise SafetyError('Старый RSA-алгоритм разрешён только для одноразового RSA-ключа.')
        sock = None
        tr = None
        phase = 'установление TCP-соединения'
        try:
            sock = socket.create_connection((self.ip, 22), timeout=7)
            # Compatibility is isolated to an explicitly confirmed one-time root key trial.
            # This affects the client's USER public-key signature, not host-key pinning
            # or the default SSH/password connections elsewhere in the manager.
            if self.legacy_rsa_signature:
                tr = paramiko.Transport(sock, disabled_algorithms={
                    'pubkeys': ['rsa-sha2-512', 'rsa-sha2-256']})
            else:
                tr = paramiko.Transport(sock)
            tr.banner_timeout = 10
            tr.auth_timeout = 12
            phase = 'согласование SSH'
            tr.start_client(timeout=12)
            phase = 'проверка ключа SSH-сервера'
            key = tr.get_remote_server_key()
            if key is None:
                raise SafetyError('SSH-сервер не предоставил host key.')
            fp = fingerprint(key.asbytes())
            previous = self.store.known(self.ip)
            if previous and previous != fp:
                raise SafetyError('ОПАСНО: SSH host key изменился! Подключение заблокировано.')
            if previous is None:
                if not self.trust_first(self.ip, fp):
                    raise SafetyError('Новый SSH host key не подтверждён владельцем.')
                self.new_fingerprint = fp
            phase = 'авторизация root'
            if self.pkey is not None:
                tr.auth_publickey('root', self.pkey)
            else:
                tr.auth_password('root', self.password)
            if not tr.is_authenticated():
                raise SafetyError('SSH-подключение есть, но root-авторизация не подтверждена.')
            self.transport = tr
            self.password = ''  # do not retain root password after authentication
            self.pkey = None  # private key retained only by key-trial caller
            tr = None
        except SafetyError:
            raise
        except Exception as exc:
            if self.pkey is not None and isinstance(exc,
                    (paramiko.BadAuthenticationType, paramiko.AuthenticationException)):
                raise SafetyError('SSH-сервер отклонил временный публичный ключ root. '
                                  'Это не проверка старого пароля.') from None
            raise SafetyError(explain_ssh_failure(exc, phase, paramiko)) from None
        finally:
            if tr is not None:
                tr.close()
            elif self.transport is None and sock is not None:
                sock.close()

    def close(self):
        if self.transport is not None:
            self.transport.close()
            self.transport = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.close()

    def run(self, cmd: str, timeout: float = 20, limit: int = 128 * 1024) -> tuple[int, str, str]:
        if not self.transport or not self.transport.is_authenticated():
            raise SafetyError('SSH-сессия не авторизована.')
        channel = self.transport.open_session(timeout=10)
        channel.exec_command(cmd)
        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                moved = False
                if channel.recv_ready():
                    stdout += channel.recv(32768)
                    moved = True
                if channel.recv_stderr_ready():
                    stderr += channel.recv_stderr(32768)
                    moved = True
                if len(stdout) + len(stderr) > limit:
                    raise SafetyError('Удалённая команда вернула слишком много данных.')
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    return channel.recv_exit_status(), stdout.decode('utf-8', 'replace'), stderr.decode('utf-8', 'replace')
                if not moved:
                    time.sleep(0.03)
            raise SafetyError('Тайм-аут SSH-команды. Повторять операцию автоматически нельзя.')
        finally:
            channel.close()

    def verify_root(self, sn: str = '') -> bool:
        rc, out, _ = self.run('id -u', timeout=10)
        if rc != 0 or out.strip() != '0':
            raise SafetyError('В SSH-сессии не подтверждены права root (uid=0).')
        if sn:
            rc, remote_sn, _ = self.run('nvram get SN', timeout=10)
            if rc == 0 and remote_sn.strip() and remote_sn.strip() != sn:
                raise SafetyError('SN на роутере не совпадает с введённым. Работа остановлена.')
        # This check does not guess model based on unrelated system information.
        rc, details, _ = self.run('cat /usr/share/xiaoqiang/xiaoqiang_version 2>/dev/null', timeout=12)
        identity = ssh_identity(details) if rc == 0 else None
        if identity and ((identity.hardware and identity.hardware != HARDWARE) or
                         (identity.firmware and identity.firmware != FIRMWARE)):
            raise SafetyError('Модель или прошивка по SSH не совпадает с веб-проверкой!')
        if identity and identity.hardware and identity.firmware:
            strict_identity(identity)
            self.verified = True
        else:
            self.verified = False
        if self.new_fingerprint:
            self.store.pin(self.ip, self.new_fingerprint)
            self.new_fingerprint = None
        return self.verified
