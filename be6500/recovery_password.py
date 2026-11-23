"""Explicit root password recovery for owner's exact RN02 / 1.0.64.

Uses the experimentally confirmed, one-shot legacy RSA public-key login.
The password goes ONLY to the interactive ``passwd root`` stdin over encrypted
SSH, never to the web handler, a shell command, config, journal or subprocess.

IMPORTANT: a failed password verification does not prove the password unchanged.
Cleanup always runs, and uncertain outcomes are returned as such.  No password
operation is automatically retried.  The remote key watchdog remains 180 sec.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass

from .core import SafetyError, root_password, strict_identity
from .recovery_key_test import (
    _validate, _web_action, make_install_script,
    make_etc_guarded_cleanup_script, make_web_cleanup_script,
)
from .ssh_client import SSHSession
from .stage import tcp_open

# Root password entered on the client's own keyboard.  No shell interpolation.
# Printable ASCII avoids control characters and divergent UTF-8/TTY encodings.
_NEW_PASSWORD = re.compile(r'^[\x21-\x7e]{12,64}$')
_FIRST_PROMPT = re.compile(
    rb'(?:new\s+(?:unix\s+)?password|enter\s+(?:a\s+)?new\s+password)\s*:', re.I)
_SECOND_PROMPT = re.compile(
    rb'(?:retype\s+(?:new\s+)?password|repeat\s+(?:new\s+)?password|confirm\s+(?:new\s+)?password)\s*:', re.I)


@dataclass(frozen=True)
class PasswordRecoveryResult:
    verified: bool
    cleaned: bool
    change_attempted: bool
    detail: str


def candidate_for_recovery(sn: str, mode: str, user_password: str = '') -> str:
    """Validate locally, *before* contacting the router."""
    derived = root_password(sn)  # also validates SN
    if mode == 'sn':
        if user_password:
            raise SafetyError('Для восстановления по SN не передавайте другой пароль.')
        return derived
    if mode != 'new':
        raise SafetyError('Неизвестный способ восстановления root.')
    if not isinstance(user_password, str) or not _NEW_PASSWORD.fullmatch(user_password):
        raise SafetyError('Новый пароль: 12–64 печатных символа ASCII, без пробелов.')
    if user_password == derived:
        raise SafetyError('Выбранный пароль совпадает с паролем по SN; используйте первый вариант.')
    return user_password


def change_password_over_ssh(session, password: str, *, timeout: float = 23.0) -> None:
    """Drive an interactive BusyBox ``passwd root`` TTY; never display its output.

    We send each secret line only after an exact prompt.  Unknown prompts,
    unexpected output, errors and timeouts fail closed; whether the password
    changed can remain unknown.  No password is put in exec_command arguments.
    """
    if not isinstance(password, str) or not password or '\n' in password or '\r' in password:
        raise SafetyError('Недопустимый пароль для смены через SSH.')
    if not session.transport or not session.transport.is_authenticated():
        raise SafetyError('Нет проверенной SSH-сессии для смены пароля.')
    channel = session.transport.open_session(timeout=10)
    try:
        channel.get_pty(term='vt100', width=80, height=24)
        channel.exec_command('passwd root')  # fixed command; never includes password
        stage = 0
        buffer = b''
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if channel.recv_ready():
                data = channel.recv(1024)
                if not data:
                    break
                buffer += data
                if len(buffer) > 4096:
                    raise SafetyError('Необычно длинный ответ passwd; состояние пароля неопределённо.')
                if stage == 0 and _FIRST_PROMPT.search(buffer):
                    channel.sendall(password.encode('ascii') + b'\n')
                    stage = 1
                    buffer = b''
                elif stage == 1 and _SECOND_PROMPT.search(buffer):
                    channel.sendall(password.encode('ascii') + b'\n')
                    stage = 2
                    buffer = b''
            elif channel.exit_status_ready():
                break
            else:
                time.sleep(0.04)
        if not channel.exit_status_ready():
            raise SafetyError('Нет завершения passwd; состояние пароля неопределённо.')
        status = channel.recv_exit_status()
        if stage != 2 or status != 0:
            raise SafetyError('passwd не подтвердил завершение; пароль мог измениться.')
    finally:
        channel.close()


def recover_root_password(web, admin_password: str, sn: str, mode: str,
                          user_password: str, cancel, trust_first, on_progress,
                          *, change_password=change_password_over_ssh) -> PasswordRecoveryResult:
    """One-time temporary SSH key, password change, independent verification, cleanup.

    The verified new password is never handed to an existing persistent SSH
    session.  If changing or verifying fails, report an *uncertain password*,
    but still restore exact original key file and /etc mode where possible.
    """
    strict_identity(web.identity)
    candidate = candidate_for_recovery(sn, mode, user_password)
    if not admin_password or not web.scheme:
        raise SafetyError('Требуется пароль веб-администратора для временного доступа.')
    if cancel.is_set():
        raise SafetyError('Отменено до начала восстановления.')
    if not tcp_open(web.ip):
        raise SafetyError('Порт SSH закрыт. Сначала включите SSH.')
    try:
        import paramiko
    except ImportError:
        raise SafetyError('Для восстановления требуется Paramiko.') from None
    key = paramiko.RSAKey.generate(2048)
    tag = secrets.token_hex(8)
    pub = key.get_name() + ' ' + key.get_base64() + ' be6500-trial-' + tag
    _validate(pub, tag)
    challenge = secrets.token_hex(16)
    expected = hashlib.sha256((challenge + ':' + sn).encode()).hexdigest()
    on_progress('Запускается однократный временный root-вход. Пароль не передаётся через HTTP.')
    may_be_installed = False
    cleaned = False
    attempted = False
    verified = False
    detail = 'Восстановление ещё не запущено.'
    key_session = None
    try:
        watchdog_start = time.monotonic()
        may_be_installed = True  # sent web action may execute even without callback
        code = _web_action(web, admin_password,
            lambda cb: make_install_script(cb, challenge, expected, pub, tag,
                                            guard_etc=True),
            cancel, on_progress)
        if code != 'R':
            raise SafetyError('Установка временного ключа не подтверждена; пароль не менялся программой.')
        if cancel.is_set():
            raise SafetyError('Отмена после установки ключа: выполняется очистка.')
        key_session = SSHSession(web.ip, '', trust_first, pkey=key,
                                 legacy_rsa_signature=True)
        key_session.connect()
        key_session.verify_root(sn)
        if cancel.is_set():
            raise SafetyError('Отмена до смены пароля; выполняется очистка.')
        # Reserve time to verify new credentials and restore the temporary key.
        if time.monotonic() - watchdog_start > 90:
            raise SafetyError('Время временного ключа истекает. Смена пароля не начата.')
        # At this point a password change may take place even if its response
        # is lost.  NEVER claim that the old password survived after this line.
        attempted = True
        on_progress('Вход root по временному ключу подтверждён. Запущена смена пароля через SSH.')
        change_password(key_session, candidate)
        on_progress('Команда passwd завершилась. Проверяем выбранный пароль отдельным SSH-входом.')
        # No rsa-sha1 weakening on password login. Independent SSH connection.
        password_session = SSHSession(web.ip, candidate, trust_first)
        try:
            password_session.connect()
            password_session.verify_root(sn)
            verified = True
        finally:
            password_session.close()
        detail = 'Новый root-пароль проверен отдельным SSH-входом.'
    except SafetyError as exc:
        if attempted:
            detail = ('Изменение пароля было начато, но подтверждение нового входа НЕ получено. '
                      'Пароль МОГ измениться; не повторяйте восстановление автоматически.')
        else:
            # Static generic error so neither remote output nor secrets reach log.
            detail = 'Смена пароля не запускалась: ' + str(exc)
    except Exception:
        detail = ('Операция прервана. Пароль мог измениться.' if attempted else
                  'Неожиданная ошибка до подтверждённой смены пароля.')
    finally:
        # Cleanup takes priority over cancellation and password verification.
        if key_session is not None and key_session.transport is not None:
            try:
                script = make_etc_guarded_cleanup_script(pub, tag)
                import shlex
                rc, out, _ = key_session.run('/bin/sh -c ' + shlex.quote(script),
                                             timeout=16, limit=256)
                if rc == 0 and out.strip() in ('C', 'A'):
                    cleaned = True
                    on_progress('Временный ключ удалён по SSH, права /etc восстановлены.')
            except (SafetyError, OSError):
                pass
            finally:
                key_session.close()
        if may_be_installed and not cleaned:
            on_progress('Выполняется одна резервная попытка очистки через веб-доступ.')
            try:
                code = _web_action(web, admin_password,
                    lambda cb: make_web_cleanup_script(cb, pub, tag, guard_etc=True),
                    threading.Event(), on_progress)
                cleaned = code in ('C','A')
            except (SafetyError, OSError):
                cleaned = False
            if cleaned:
                on_progress('Очистка временного ключа и восстановление прав /etc подтверждены.')
            else:
                on_progress('ВНИМАНИЕ: очистка ключа и/или прав /etc НЕ подтверждена.')
        web.token = ''
        key = None
    if verified and cleaned:
        detail = 'Новый пароль root проверен; ключ удалён, права /etc восстановлены.'
    elif verified and not cleaned:
        detail = ('Новый пароль root проверен, но очистка временного ключа или '
                  'восстановление прав /etc НЕ подтверждены.')
    return PasswordRecoveryResult(verified, cleaned, attempted, detail)
