"""Read-only, one-shot capability check before any root-password recovery.

The authenticated RN02 firmware handler is vulnerable and can have side effects
(MAC filtering / logs) independently of this read-only script. The owner must
explicitly consent. This module NEVER stages an SSH key or changes passwords.
"""
from __future__ import annotations

import hashlib
import http.server
import re
import secrets
import threading
import time
from dataclasses import dataclass

from .core import SafetyError, local_ip_for, root_password, strict_identity, validate_target
from .router import AmbiguousActivationError
from .stage import build_payload, tcp_open

_RESULT = re.compile(r'^[RN][MNX][YN][CPN][PLEX]$')
_CALLBACK = re.compile(r'^http://(?:10|172|192)\.[0-9.:]+/R[0-9A-F]{32}$')


@dataclass(frozen=True)
class RecoveryReadiness:
    code: str

    @property
    def can_consider_recovery(self) -> bool:
        # Even an affirmative diagnosis does not authorize or prove a working
        # pubkey login and password-writing mechanism. Separate live test needed.
        return self.code[:3] == 'RMY' and self.code[3] in 'CP'

    def descriptions(self) -> tuple[str, ...]:
        if not _RESULT.fullmatch(self.code):
            raise SafetyError('Некорректный ответ проверки восстановления.')
        uid, sn, keypath, changer, shadow = self.code
        return (
            {'R':'Права UID 0 через веб-обработчик подтверждены.',
             'N':'Команда выполнена без UID 0: восстановление невозможно.'}[uid],
            {'M':'Внутренний SN совпадает с введённым.',
             'N':'SN не совпадает — восстановление остановлено.',
             'X':'Не удалось проверить SN — восстановление остановлено.'}[sn],
            {'Y':'Путь /etc/dropbear/authorized_keys выглядит пригодным по типу.',
             'N':'Путь ключей отсутствует или имеет неподходящий тип.'}[keypath],
            {'C':'Обнаружена команда chpasswd (работоспособность не проверена).',
             'P':'Обнаружена команда passwd; chpasswd не найдена.',
             'N':'Не найдены команды штатной смены пароля.'}[changer],
            {'P':'Запись root в /etc/shadow содержит поле пароля.',
             'L':'Запись root выглядит заблокированной.',
             'E':'Поле пароля root пустое.',
             'X':'Статус записи root не удалось определить.'}[shadow],
        )


def make_readonly_script(callback: str, challenge: str, sn_hash: str) -> bytes:
    """Fixed script: no passwords, SN or shadow hashes leave the router."""
    if not _CALLBACK.fullmatch(callback):
        raise SafetyError('Некорректный адрес для диагностики восстановления.')
    if not re.fullmatch(r'[0-9a-f]{32}', challenge) or not re.fullmatch(r'[0-9a-f]{64}', sn_hash):
        raise SafetyError('Недопустимые контрольные значения.')
    script = f'''#!/bin/sh
# Read-only: UID, challenge-hashed SN, key-path type, available commands, root hash status.
U=N
S=X
K=N
C=N
H=X
[ "$(id -u 2>/dev/null)" = 0 ] && U=R
if command -v sha256sum >/dev/null 2>&1; then
    V="$(nvram get SN 2>/dev/null)"
    if [ -n "$V" ]; then
        T="$(printf '%s' '{challenge}:'"$V" | sha256sum 2>/dev/null)"
        T=${{T%% *}}
        [ "$T" = '{sn_hash}' ] && S=M || S=N
    fi
fi
if [ -d /etc/dropbear ] && [ ! -L /etc/dropbear ] && \\
   [ ! -L /etc/dropbear/authorized_keys ] && \\
   {{ [ ! -e /etc/dropbear/authorized_keys ] || [ -f /etc/dropbear/authorized_keys ]; }}; then
    K=Y
fi
if command -v chpasswd >/dev/null 2>&1; then
    C=C
elif command -v passwd >/dev/null 2>&1; then
    C=P
fi
if [ -r /etc/shadow ]; then
    while IFS=: read -r USER HASH REMAINDER; do
        if [ "$USER" = root ]; then
            case "$HASH" in
                '') H=E ;;
                '!'*|'*'*) H=L ;;
                *) H=P ;;
            esac
            break
        fi
    done < /etc/shadow
fi
/usr/bin/curl -fsS -m 6 -o /dev/null '{callback}/'"$U$S$K$C$H" >/dev/null 2>&1
'''
    return script.encode('ascii')


class RecoveryProbeServer:
    def __init__(self, target_ip: str, sn: str):
        self.target = validate_target(target_ip)
        self.bind = local_ip_for(self.target)
        root_password(sn)  # validate locally; does not reveal this value on the network
        challenge = secrets.token_hex(16)
        sn_hash = hashlib.sha256((challenge + ':' + sn).encode()).hexdigest()
        token = secrets.token_hex(16).upper()
        self.path = '/S' + token
        self.reply_path = '/R' + token
        self.downloaded = threading.Event()
        self.completed = threading.Event()
        self.result: str | None = None
        self._lock = threading.Lock()
        self._claimed = False
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.client_address[0] != owner.target:
                    self.send_error(404)
                    return
                if self.path == owner.path:
                    with owner._lock:
                        if owner._claimed:
                            self.send_error(410)
                            return
                        owner._claimed = True
                    payload = make_readonly_script(
                        'http://' + owner.bind + ':' + str(owner.server.server_port)
                        + owner.reply_path, challenge, sn_hash)
                    try:
                        self.send_response(200)
                        self.send_header('Content-Type', 'text/plain; charset=us-ascii')
                        self.send_header('Cache-Control', 'no-store')
                        self.send_header('Content-Length', str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        self.wfile.flush()
                        owner.downloaded.set()
                    except OSError:
                        pass
                    return
                prefix = owner.reply_path + '/'
                if self.path.startswith(prefix) and owner.downloaded.is_set():
                    code = self.path[len(prefix):]
                    if not _RESULT.fullmatch(code):
                        self.send_error(400)
                        return
                    with owner._lock:
                        if owner.result is not None:
                            self.send_error(410)
                            return
                        owner.result = code
                    self.send_response(204)
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    owner.completed.set()
                    return
                self.send_error(404)

            def log_message(self, *args):
                pass

        try:
            self.server = http.server.ThreadingHTTPServer((self.bind, 0), Handler)
        except OSError:
            raise SafetyError('Не удалось запустить локальный одноразовый сервер диагностики.') from None
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def payload(self) -> str:
        return build_payload(f'{self.bind}:{self.server.server_port}', self.path)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def check_recovery_readiness(web, admin_password: str, sn: str,
                             cancel: threading.Event, on_progress) -> RecoveryReadiness:
    """Exactly one authenticated vulnerability-handler invocation; no auto-retry."""
    strict_identity(web.identity)
    if not web.scheme or not admin_password:
        raise SafetyError('Сначала проверьте роутер и введите пароль веб-администратора.')
    root_password(sn)
    if cancel.is_set():
        raise SafetyError('Диагностика отменена до начала.')
    if not tcp_open(web.ip):
        raise SafetyError('Сначала временно включите SSH. Порт 22 сейчас закрыт.')
    web.recheck()
    try:
        web.login(admin_password, allow_legacy=False)
        web.recheck()
        if cancel.is_set():
            raise SafetyError('Диагностика отменена до веб-запроса.')
        with RecoveryProbeServer(web.ip, sn) as stage:
            on_progress('Одноразовая диагностика готовности. Пароль и SSH-ключи не меняются.')
            try:
                web.activate_request(stage.payload)
            except AmbiguousActivationError:
                on_progress('Ответ веб-запроса неопределённый, ожидаем отклика без повтора.')
            deadline = time.monotonic() + 24
            while time.monotonic() < deadline:
                if cancel.is_set():
                    raise SafetyError('Диагностика прервана после запроса. Автоповтор запрещён.')
                if stage.completed.wait(timeout=0.2):
                    if not stage.result:
                        raise SafetyError('Пустой ответ диагностики восстановления.')
                    return RecoveryReadiness(stage.result)
            if stage.downloaded.is_set():
                raise SafetyError('Роутер получил диагностический файл, но не ответил. Не повторяйте автоматически.')
            raise SafetyError('Роутер не получил диагностический файл. Проверьте сетевой экран Windows.')
    finally:
        web.token = ''
