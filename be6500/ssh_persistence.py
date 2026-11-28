"""Narrowly scoped, read-only indicators for Dropbear boot and persistence.

This is an inventory, NOT enablement and NOT proof of persistence after reboot.
No credentials, host-key content, general NVRAM listings, or file content read.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError

# All paths and the single NVRAM key are fixed literals, not user inputs.
# Never surface unfiltered raw NVRAM output, even when the value is unexpected.
SSH_BOOT_COMMAND = r'''printf 'START|1\n'
if command -v nvram >/dev/null 2>&1; then
 if value=$(nvram get ssh_en 2>/dev/null); then
  case "$value" in 1) n=enabled;; 0) n=disabled;; '') n=missing;; *) n=other;; esac
 else
  n=unavailable
 fi
else
 n=unavailable
fi
printf 'N|%s\n' "$n"
if [ -f /etc/init.d/dropbear ]; then
 if [ -x /etc/init.d/dropbear ]; then d=executable; else d=not_executable; fi
else
 d=absent
fi
printf 'D|%s\n' "$d"
r=absent
for p in /etc/rc.d/S*dropbear; do
 if [ -L "$p" ] && [ -e "$p" ]; then r=present; break; fi
done
printf 'R|%s\n' "$r"
# Xiaomi release firmware may gate Dropbear on the firmware CHANNEL.
# Never transmit raw UCI output: classify locally on the router only.
if command -v uci >/dev/null 2>&1; then
 if value=$(uci -q get /usr/share/xiaoqiang/xiaoqiang_version.version.CHANNEL 2>/dev/null); then
  case "$value" in release) c=release;; debug) c=debug;; stable) c=stable;; *) c=other;; esac
 else
  c=unavailable
 fi
else
 c=unavailable
fi
printf 'C|%s\n' "$c"
# Search only for fixed markers, no script contents or paths in output.
# Markers do NOT prove any boot-blocking condition.
if [ ! -r /etc/init.d/dropbear ]; then
 g=unreadable
elif command -v grep >/dev/null 2>&1 &&
     grep -F -q 'ssh_en' /etc/init.d/dropbear &&
     grep -F -q 'channel' /etc/init.d/dropbear &&
     grep -F -q 'release' /etc/init.d/dropbear; then
 g=markers
else
 g=not_observed
fi
printf 'G|%s\n' "$g"
# Inspect only the visible shell structure of the release boot guard.
# Accept the previous verified release condition AND an owner-observed exact
# six-X literal variant: ssh_en != 1 OR channel == "XXXXXX". These have
# DIFFERENT semantics, so classify them separately. Unknown or mixed guard
# variants must fail closed. No source lines are sent to the computer.
# Never execute or change /etc/init.d/dropbear.
if [ ! -r /etc/init.d/dropbear ]; then
 h=unreadable
elif ! command -v awk >/dev/null 2>&1; then
 h=unavailable
else
 if result=$(LC_ALL=C awk '
  function canonical(line) {
    sub(/\r$/, "", line)
    if (line ~ /^[[:space:]]*#/) return ""
    sub(/[[:space:]]+#.*$/, "", line)
    # POSIX backslash+newline joins a split shell condition.
    sub(/\\[[:space:]]*$/, "", line)
    gsub(/[[:space:]]/, "", line)
    # Only normalize constant literal quotes; retain variable quotes.
    gsub(/"1"/, "1", line)
    gsub(/"release"/, "release", line)
    gsub(/"XXXXXX"/, "XXXXXX", line)
    # Also accept single-quoted constant literals, but never unquoted vars.
    gsub(/\0471\047/, "1", line)
    gsub(/\047release\047/, "release", line)
    gsub(/\047XXXXXX\047/, "XXXXXX", line)
    # Braced variables refer to the same fixed shell identifiers.
    gsub(/\$\{flg_ssh\}/, "$flg_ssh", line)
    gsub(/\$\{channel\}/, "$channel", line)
    return line
  }
  function valid_guard(condition, a, b, c, d, e, f) {
    a="if[\"$flg_ssh\"!=1-o\"$channel\"=release];then"
    b="if[\"$channel\"=release-o\"$flg_ssh\"!=1];then"
    c="if[\"$flg_ssh\"!=1]||[\"$channel\"=release];then"
    d="if[\"$channel\"=release]||[\"$flg_ssh\"!=1];then"
    e="iftest\"$flg_ssh\"!=1-o\"$channel\"=release;then"
    f="iftest\"$channel\"=release-o\"$flg_ssh\"!=1;then"
    # POSIX allows "then" on a new line without the separating semicolon.
    return (condition==a || condition==b || condition==c || \
            condition==d || condition==e || condition==f)
  }
  function valid_masked_guard(condition, a, b) {
    # EXACT six-X constant: do not accept arbitrary strings or wildcards.
    a="if[\"$flg_ssh\"!=1-o\"$channel\"=XXXXXX];then"
    b="if[\"$channel\"=XXXXXX-o\"$flg_ssh\"!=1];then"
    return condition==a || condition==b
  }
  function valid_condition(condition, c) {
    if (valid_guard(condition)) return 1
    # The semicolon is optional when "then" starts on a new physical line.
    c=condition; sub(/then$/, ";then", c)
    if (valid_guard(c)) return 1
    if (valid_masked_guard(condition) || valid_masked_guard(c)) return 2
    return 0
  }
  function mark_verified() {
    if (variant==1) verified=1
    else if (variant==2) masked_found=1
    phase=0
  }
  function after_then(tail) {
    if (tail == "") { phase=2; return }
    if (tail=="return0" || tail=="return0;") { phase=3; return }
    if (tail=="return0;fi" || tail=="return0;fi;") { mark_verified(); return }
    phase=0
  }
  {
    # Preserve the previously released checker: an exact old guard line
    # followed by return 0 within eight physical lines remains accepted.
    # Broaden only by additional independently recognised forms below.
    if ($0 ~ /^[[:space:]]*if[[:space:]]+\[/ &&
        index($0, "\"$flg_ssh\" != \"1\"") &&
        index($0, "-o \"$channel\" = \"release\"")) {
      legacy=1; legacy_first=NR
    } else if (legacy && NR<=legacy_first+8) {
      if ($0 ~ /^[[:space:]]*return[[:space:]]+0([[:space:]]*(;|#|$))/)
        legacy_found=1
      if ($0 ~ /^[[:space:]]*fi([[:space:]]|$)/)
        legacy=0
    }
    if (legacy && NR>legacy_first+8) legacy=0
    s=canonical($0)
    if (s=="") next
    if (phase==2) {
      if (s=="return0" || s=="return0;") phase=3
      else if (s=="return0;fi" || s=="return0;fi;") mark_verified()
      else phase=0
      next
    }
    if (phase==3) {
      if (s=="fi" || s=="fi;") mark_verified()
      else phase=0
      next
    }
    if (phase==0) {
      if (s !~ /^if\[/ && s !~ /^iftest/) next
      phase=1; accumulated=""; pieces=0
    }
    if (phase==1) {
      pieces++
      if (pieces>5 || length(accumulated)+length(s)>512) { phase=0; next }
      accumulated=accumulated s
      n=index(accumulated,"then")
      if (n>0) {
        guard=substr(accumulated,1,n+3)
        suffix=substr(accumulated,n+4)
        variant=valid_condition(guard)
        if (variant) after_then(suffix)
        else phase=0
      }
    }
  }
  END {
    if ((verified || legacy_found) && masked_found) print "not_confirmed"
    else if (verified || legacy_found) print "release_return"
    else if (masked_found) print "masked_return"
    else print "not_confirmed"
  }
 ' /etc/init.d/dropbear 2>/dev/null); then
  case "$result" in
   release_return|masked_return|not_confirmed) h=$result;;
   *) h=unavailable;;
  esac
 else
  h=unavailable
 fi
fi
printf 'H|%s\n' "$h"
# One final pre-install feasibility check. No file creation or content transfer.
# /data must be the confirmed UBI1_1 read-write filesystem; never guess.
p=unavailable
if [ -r /proc/mounts ] && command -v awk >/dev/null 2>&1; then
 if value=$(LC_ALL=C awk '
  $2=="/data" {
    count++
    # These aliases for the same ubi1_1/"cfg" volume are already allowed
    # by the existing mount_usage and ubi_live inventory. Do not broaden
    # to arbitrary UBI volumes or other filesystem types.
    if (($1=="ubi1_1" || $1=="ubi1:cfg" || $1=="/dev/ubi1_1") &&
        $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/ &&
        $4 !~ /(^|,)ro(,|$)/) ok=1
    else ok=0
  }
  END {
    if (count==0) print "missing"
    else if (count==1 && ok==1) print "ubi1_rw"
    else print "other"
  }
 ' /proc/mounts 2>/dev/null); then
  case "$value" in ubi1_rw|other|missing) p=$value;; esac
 fi
fi
printf 'P|%s\n' "$p"
# This tests only whether the stock firewall service is linked at boot.
f=missing
if ! command -v uci >/dev/null 2>&1; then
 f=unavailable
elif [ -x /etc/init.d/firewall ]; then
 for link in /etc/rc.d/S*firewall; do
  if [ -L "$link" ] && [ -e "$link" ]; then f=linked; break; fi
 done
fi
printf 'F|%s\n' "$f"
# Reserve a dedicated namespace; don't overwrite any prior firewall section or file.
b=unavailable
if command -v uci >/dev/null 2>&1; then
 if [ -e /data/be6500_ssh ] || [ -L /data/be6500_ssh ] ||
    uci -q get firewall.be6500_ssh >/dev/null 2>&1; then
  b=occupied
 else
  b=free
 fi
fi
printf 'B|%s\n' "$b"
# Examine existence/type only; NEVER read host-key bytes or print file names.
k=missing
if [ -L /etc/dropbear/dropbear_rsa_host_key ]; then
 k=link
elif [ -f /etc/dropbear/dropbear_rsa_host_key ]; then
 if [ -s /etc/dropbear/dropbear_rsa_host_key ]; then k=regular; else k=empty; fi
elif [ -e /etc/dropbear/dropbear_rsa_host_key ]; then
 k=other
fi
printf 'K|%s\n' "$k"
printf 'END|1\n' '''


@dataclass(frozen=True)
class SSHBootReport:
    ssh_en: str
    init_script: str
    rc_link: str
    channel: str
    guard_markers: str
    release_guard: str
    data_mount: str = 'unavailable'
    firewall_service: str = 'unavailable'
    target_slot: str = 'unavailable'
    current_host_key: str = 'missing'

    def lines(self) -> list[str]:
        n = {'enabled': '1 (включён)', 'disabled': '0 (выключен)',
             'missing': 'отсутствует', 'other': 'не распознан',
             'unavailable': 'недоступен'}[self.ssh_en]
        d = {'executable': 'есть, исполняемый', 'not_executable': 'есть, но не исполняемый',
             'absent': 'не обнаружен'}[self.init_script]
        r = {'present': 'обнаружена', 'absent': 'не обнаружена'}[self.rc_link]
        c = {'release': 'release', 'debug': 'debug', 'stable': 'stable',
             'other': 'другое значение', 'unavailable': 'определить не удалось'}[self.channel]
        g = {'markers': 'в скрипте найдены маркеры ssh_en/channel/release',
             'not_observed': 'совместные маркеры не найдены',
             'unreadable': 'скрипт недоступен для чтения'}[self.guard_markers]
        h = {'release_return': 'подтверждена ветка досрочного выхода при release',
             'masked_return': 'подтверждён изменённый вариант с XXXXXX (не заводской release)',
             'not_confirmed': 'точная ветка не подтверждена',
             'unreadable': 'скрипт недоступен',
             'unavailable': 'проверка недоступна'}[self.release_guard]
        p = {'ubi1_rw': 'ubi1_1 / UBIFS / rw подтверждено',
             'other': 'не соответствует ожидаемой схеме',
             'missing': 'отсутствует отдельное монтирование',
             'unavailable': 'не удалось определить'}[self.data_mount]
        f = {'linked': 'имеется штатный автозапуск firewall',
             'missing': 'не найден штатный автозапуск firewall',
             'unavailable': 'проверка недоступна'}[self.firewall_service]
        b = {'free': 'свободно', 'occupied': 'уже занято (ничего не заменять)',
             'unavailable': 'проверка недоступна'}[self.target_slot]
        k = {'regular': 'существует непустой обычный файл',
             'empty': 'пустой файл', 'link': 'символическая ссылка',
             'missing': 'отсутствует', 'other': 'нестандартный тип'}[self.current_host_key]
        return [
            'Xiaomi BE6500 RN02 / 1.0.64 — признаки запуска SSH после перезагрузки',
            'ТОЛЬКО ЧТЕНИЕ: ssh_en, элементы запуска, канал и условие в скрипте.',
            'Пароли, ключи SSH, текст скрипта, весь NVRAM и NAND не передаются.',
            '',
            ' nvram ssh_en: ' + n,
            ' /etc/init.d/dropbear: ' + d,
            ' штатная ссылка /etc/rc.d/S*dropbear: ' + r,
            ' канал прошивки CHANNEL: ' + c,
            ' проверка маркеров в /etc/init.d/dropbear: ' + g,
            ' проверка условия штатного запуска Dropbear: ' + h,
            '',
            'Готовность минимального механизма сохранения SSH (только метаданные):',
            ' /data: ' + p,
            ' штатный firewall: ' + f,
            ' отдельное место для механизма: ' + b,
            ' текущий ключ Dropbear: ' + k,
            '',
            ('Обнаружен известный вариант с литералом XXXXXX. При ssh_en=0 '
             'штатный запуск Dropbear прерывается; это не подтверждает наличие '
             'постоянного SSH.'
             if self.release_guard == 'masked_return'
             else 'Скрипт содержит условие, которое при release может прерывать штатный '
             'запуск Dropbear. Это не доказывает работу SSH после перезагрузки.'
             if self.channel == 'release' and self.release_guard == 'release_return'
             else 'Причина отсутствия SSH при загрузке пока не установлена.'),
            'Это проверка готовности, а не доказательство выполнения firewall include при загрузке.',
            'Только признаки текущего состояния, не доказательство причины.',
            'Никакие файлы, NVRAM, SSH, загрузочные флаги и NAND не изменялись.',
            'Дальнейшие изменения постоянного SSH не разрешены этим отчётом.',
        ]


def parse_ssh_boot(raw: str) -> SSHBootReport:
    if not isinstance(raw, str) or not raw or len(raw) > 320 or '\x00' in raw:
        raise SafetyError('Неверный объём ответа о запуске SSH.')
    a = raw.splitlines()
    if len(a) != 12 or a[0] != 'START|1' or a[-1] != 'END|1':
        raise SafetyError('Ответ о запуске SSH неполный или неожиданный.')
    if not all(a[i].startswith(tag) for i, tag in enumerate(('N|','D|','R|','C|','G|','H|','P|','F|','B|','K|'), start=1)):
        raise SafetyError('Ответ о запуске SSH имеет неправильный формат.')
    n, d, r, c, g, h, p, f, b, k = (a[i][2:] for i in range(1, 11))
    if n not in ('enabled','disabled','missing','other','unavailable'):
        raise SafetyError('Неверное состояние ssh_en.')
    if d not in ('executable','not_executable','absent') or r not in ('present','absent'):
        raise SafetyError('Неверное состояние автозапуска SSH.')
    if c not in ('release','debug','stable','other','unavailable'):
        raise SafetyError('Неверное состояние канала прошивки.')
    if g not in ('markers','not_observed','unreadable'):
        raise SafetyError('Неверное состояние проверки скрипта Dropbear.')
    if h not in ('release_return','masked_return','not_confirmed','unreadable','unavailable'):
        raise SafetyError('Неверное состояние проверки условия запуска.')
    if p not in ('ubi1_rw', 'other', 'missing', 'unavailable'):
        raise SafetyError('Неверная информация о временном/постоянном хранилище.')
    if f not in ('linked', 'missing', 'unavailable'):
        raise SafetyError('Неверная информация о запуске firewall.')
    if b not in ('free', 'occupied', 'unavailable'):
        raise SafetyError('Неверное состояние целевого места настройки SSH.')
    if k not in ('regular', 'empty', 'link', 'missing', 'other'):
        raise SafetyError('Неверная информация о типе ключа SSH.')
    return SSHBootReport(n, d, r, c, g, h, p, f, b, k)


def inspect_ssh_boot(session) -> SSHBootReport:
    """Precondition: caller already authenticated to verified RN02 via web + SSH."""
    rc, out, err = session.run('id -u', timeout=10, limit=64)
    if rc != 0 or out.strip() != '0' or err:
        raise SafetyError('Права root не подтверждены, проверка автозапуска SSH остановлена.')
    rc, raw, err = session.run(SSH_BOOT_COMMAND, timeout=12, limit=512)
    if rc != 0 or err:
        raise SafetyError('Не удалось проверить признаки запуска SSH.')
    return parse_ssh_boot(raw)
