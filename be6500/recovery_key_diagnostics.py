"""One-shot, read-only diagnosis of public-key rejection, including Dropbear help.

No key installation, password change, process restart, or file writes. The
firmware web handler itself may change unrelated MAC-filter/log state; the GUI
requires independent opt-in. Never relay credentials, keys, process arguments,
raw file metadata, or filenames: only fixed-category status letters.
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

_CB = re.compile(r'^http://(?:10|172|192)\.[0-9.:]+/R[0-9A-F]{32}$')
_RESULT = re.compile(r'^[RN][MNX][SLOWTX][SLOWTX][ASUX][ROX][NWTDX][YNX][YNX][SALUX]$')


@dataclass(frozen=True)
class KeyRejectDiagnostics:
    code: str

    def descriptions(self) -> tuple[str, ...]:
        if not _RESULT.fullmatch(self.code):
            raise SafetyError('Некорректный ответ диагностики отказа ключа.')
        uid, sn, etc_dir, dropbear_dir, keyfile, home, process, option_d, sha2, rootkeys = self.code
        return (
            {'R':'Права UID 0 подтверждены.', 'N':'Прав UID 0 нет.'}[uid],
            {'M':'SN совпадает.', 'N':'SN не совпадает — другие выводы ненадёжны.',
             'X':'SN проверить не удалось.'}[sn],
            self._directory_status('/etc', etc_dir),
            self._directory_status('/etc/dropbear', dropbear_dir),
            {'S':'Текущий authorized_keys имеет допустимые права и владельца.',
             'A':'Файл authorized_keys сейчас отсутствует (после очистки это допустимо).',
             'U':'Текущий authorized_keys имеет неподходящий тип, владельца или права.',
             'X':'Состояние authorized_keys определить не удалось.'}[keyfile],
            {'R':'Домашний каталог root в /etc/passwd: /root.',
             'O':'Домашний каталог root отличается от /root (сам путь не передаётся).',
             'X':'Домашний каталог root определить не удалось.'}[home],
            {'N':'У работающего Dropbear явных запретных флагов -w, -t, -D не обнаружено; это не доказывает поддержку ключа.',
             'W':'Работающий Dropbear запущен с -w: вход root запрещён.',
             'T':'Обнаружен -t: сервер может требовать два фактора.',
             'D':'Обнаружен -D: каталог ключей может быть переопределён.',
             'X':'Аргументы работающего Dropbear проверить не удалось.'}[process],
            {'Y':'Справка Dropbear упоминает параметр -D для каталога ключей.',
             'N':'Справка Dropbear не упоминает -D; возможность не подтверждена.',
             'X':'Справку Dropbear безопасно проверить не удалось.'}[option_d],
            {'Y':'В исполняемом файле Dropbear найден маркер rsa-sha2-256 (не доказательство успешного входа).',
             'N':'Маркер rsa-sha2-256 в исполняемом файле Dropbear не найден (это не доказательство отсутствия поддержки).',
             'X':'Проверить наличие маркера rsa-sha2-256 не удалось.'}[sha2],
            {'S':'Путь /root/.ssh/authorized_keys существует, владелец root и нет записи для группы/остальных.',
             'A':'Путь /root/.ssh/authorized_keys отсутствует; это не доказывает, какой путь использует Dropbear.',
             'L':'В пути /root/.ssh/authorized_keys обнаружена символическая ссылка.',
             'U':'Путь /root/.ssh/authorized_keys существует, но тип или права требуют проверки.',
             'X':'Метаданные /root/.ssh/authorized_keys определить не удалось.'}[rootkeys],
        )


    @staticmethod
    def _directory_status(path: str, code: str) -> str:
        label = 'Каталог ' + path + ': '
        return label + {
            'S': 'владелец root, нет записи для группы и остальных.',
            'L': 'символическая ссылка; проверка реального пути не выполнялась.',
            'O': 'владелец не root.',
            'W': 'разрешена запись для группы или остальных.',
            'T': 'отсутствует или не является каталогом.',
            'X': 'права или тип определить не удалось.',
        }[code]


def make_readonly_script(callback: str, challenge: str, sn_hash: str) -> bytes:
    if (not _CB.fullmatch(callback) or not re.fullmatch(r'[0-9a-f]{32}', challenge)
            or not re.fullmatch(r'[0-9a-f]{64}', sn_hash)):
        raise SafetyError('Некорректные параметры диагностики SSH-ключа.')
    script = f'''#!/bin/sh
# Only metadata and fixed binary help/marker probes; never read SSH secrets.
U=N; S=X; E=X; D=X; A=X; H=X; P=X; F=X; G=X; K=X
[ "$(id -u 2>/dev/null)" = 0 ] && U=R
if command -v sha256sum >/dev/null 2>&1; then
    V="$(nvram get SN 2>/dev/null)"
    if [ -n "$V" ]; then
        N="$(printf '%s' '{challenge}:'"$V" | sha256sum 2>/dev/null)"; N=${{N%% *}}
        [ "$N" = '{sn_hash}' ] && S=M || S=N
    fi
fi
if command -v stat >/dev/null 2>&1; then
    classify_dir() {{
        ITEM="$1"
        if [ -L "$ITEM" ]; then printf L; return; fi
        if [ ! -d "$ITEM" ]; then printf T; return; fi
        META="$(stat -c '%u:%a' "$ITEM" 2>/dev/null)" || {{ printf X; return; }}
        OWNER=${{META%%:*}}; MODE=${{META#*:}}
        case "$MODE" in
            [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
            *) printf X; return ;;
        esac
        if [ "$OWNER" != 0 ]; then printf O; return; fi
        if [ $((0$MODE & 022)) -ne 0 ]; then printf W; return; fi
        printf S
    }}
    E="$(classify_dir /etc)"
    D="$(classify_dir /etc/dropbear)"
    check_permissions() {{
        ITEM="$1"
        [ ! -L "$ITEM" ] || return 1
        META="$(stat -c '%u:%a' "$ITEM" 2>/dev/null)" || return 2
        OWNER=${{META%%:*}}; MODE=${{META#*:}}
        [ "$OWNER" = 0 ] || return 1
        case "$MODE" in
            [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
            *) return 2 ;;
        esac
        [ $((0$MODE & 022)) -eq 0 ] || return 1
        return 0
    }}
    AK=/etc/dropbear/authorized_keys
    if [ -L "$AK" ]; then
        A=U
    elif [ -e "$AK" ]; then
        if [ -f "$AK" ]; then
            check_permissions "$AK"; RC=$?
            [ "$RC" = 0 ] && A=S
            [ "$RC" = 1 ] && A=U
        else
            A=U
        fi
    else
        A=A
    fi
fi
if [ -r /etc/passwd ]; then
    while IFS=: read -r ACCOUNT PW NUM GRP INFO HOME SHELL; do
        if [ "$ACCOUNT" = root ]; then
            [ "$HOME" = /root ] && H=R || H=O
            break
        fi
    done < /etc/passwd
fi
if command -v tr >/dev/null 2>&1 && command -v grep >/dev/null 2>&1; then
    for PROC in /proc/[0-9]*; do
        [ -r "$PROC/comm" ] && [ -r "$PROC/cmdline" ] || continue
        [ "$(cat "$PROC/comm" 2>/dev/null)" = dropbear ] || continue
        ARGS="$(tr '\\000' '\\n' < "$PROC/cmdline" 2>/dev/null)" || continue
        if [ "$P" = X ]; then P=N; fi
        if printf '%s\\n' "$ARGS" | grep -q '^-w$'; then P=W; break; fi
        if printf '%s\\n' "$ARGS" | grep -q '^-t$'; then P=T; break; fi
        if printf '%s\\n' "$ARGS" | grep -q '^-D'; then P=D; break; fi
    done
fi
# Inspect the running server family's documented capabilities without restarting it.
# The fixed -h option prints help only; never invoke the daemon without -h.
BIN=
if [ -x /usr/sbin/dropbear ]; then BIN=/usr/sbin/dropbear
elif [ -x /sbin/dropbear ]; then BIN=/sbin/dropbear
fi
if [ -n "$BIN" ]; then
    HELP="$("$BIN" -h 2>&1)"
    if [ -n "$HELP" ]; then
        case "$HELP" in *'-D '*|*'-D <'*) F=Y ;; *) F=N ;; esac
    fi
    if command -v strings >/dev/null 2>&1 && command -v grep >/dev/null 2>&1; then
        if strings "$BIN" 2>/dev/null | grep -q -F 'rsa-sha2-256'; then G=Y
        else G=N
        fi
    fi
fi
# Inspect only metadata, never authorized_keys contents or keys themselves.
if [ -L /root/.ssh ] || [ -L /root/.ssh/authorized_keys ]; then
    K=L
elif [ ! -e /root/.ssh/authorized_keys ]; then
    K=A
elif [ -f /root/.ssh/authorized_keys ] && [ -d /root/.ssh ]; then
    if command -v stat >/dev/null 2>&1; then
        DM="$(stat -c '%u:%a' /root/.ssh 2>/dev/null)"
        FM="$(stat -c '%u:%a' /root/.ssh/authorized_keys 2>/dev/null)"
        case "$DM:$FM" in
            0:[0-7][0-7][0-7]:0:[0-7][0-7][0-7])
                DMO="${{DM#*:}}"; FMO="${{FM#*:}}"
                if [ $((0$DMO & 022)) -eq 0 ] && [ $((0$FMO & 022)) -eq 0 ]; then K=S
                else K=U
                fi ;;
            *) K=X ;;
        esac
    fi
else
    K=U
fi
/usr/bin/curl -fsS -m 6 -o /dev/null '{callback}/'"$U$S$E$D$A$H$P$F$G$K" >/dev/null 2>&1
'''
    return script.encode('ascii')


class KeyRejectProbeServer:
    def __init__(self, ip: str, sn: str):
        self.target = validate_target(ip)
        self.bind = local_ip_for(self.target)
        root_password(sn)
        challenge = secrets.token_hex(16)
        digest = hashlib.sha256((challenge + ':' + sn).encode()).hexdigest()
        token = secrets.token_hex(16).upper()
        self.path, self.reply_path = '/S' + token, '/R' + token
        self.downloaded, self.completed = threading.Event(), threading.Event()
        self.result: str | None = None
        self._lock = threading.Lock()
        self._claimed = False
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.client_address[0] != owner.target:
                    self.send_error(404); return
                if self.path == owner.path:
                    with owner._lock:
                        if owner._claimed:
                            self.send_error(410); return
                        owner._claimed = True
                    payload = make_readonly_script(
                        'http://' + owner.bind + ':' + str(owner.server.server_port)
                        + owner.reply_path, challenge, digest)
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
                        self.send_error(400); return
                    with owner._lock:
                        if owner.result is not None:
                            self.send_error(410); return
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
            raise SafetyError('Не удалось запустить сервер диагностики отказа SSH-ключа.') from None
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def payload(self) -> str:
        return build_payload(f'{self.bind}:{self.server.server_port}', self.path)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def inspect_key_rejection(web, admin_password: str, sn: str,
                          cancel: threading.Event, on_progress) -> KeyRejectDiagnostics:
    strict_identity(web.identity)
    root_password(sn)
    if not admin_password or not web.scheme:
        raise SafetyError('Сначала введите пароль веб-администратора.')
    if cancel.is_set():
        raise SafetyError('Проверка отменена до начала.')
    if not tcp_open(web.ip):
        raise SafetyError('Порт 22 закрыт: сначала включите SSH.')
    web.recheck()
    try:
        web.login(admin_password, allow_legacy=False)
        web.recheck()
        if cancel.is_set():
            raise SafetyError('Проверка отменена до веб-запроса.')
        with KeyRejectProbeServer(web.ip, sn) as stage:
            on_progress('Диагностика настроек Dropbear только по метаданным. SSH-ключи и пароль не меняются.')
            try:
                web.activate_request(stage.payload)
            except AmbiguousActivationError:
                on_progress('Ответ веб-запроса неопределённый. Ожидаем ответ без повтора.')
            deadline = time.monotonic() + 24
            while time.monotonic() < deadline:
                if cancel.is_set():
                    raise SafetyError('Проверка прервана после запроса. Автоповтор запрещён.')
                if stage.completed.wait(timeout=0.2):
                    if not stage.result:
                        raise SafetyError('Пустой ответ диагностики ключа.')
                    result = KeyRejectDiagnostics(stage.result)
                    result.descriptions()
                    return result
            if stage.downloaded.is_set():
                raise SafetyError('Роутер получил диагностический файл, но не ответил. Не повторяйте автоматически.')
            raise SafetyError('Роутер не получил файл диагностики. Проверьте сетевой экран ПК.')
    finally:
        web.token = ''
