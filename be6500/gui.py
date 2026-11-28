"""Windows-first Tkinter GUI. All router I/O runs outside the UI thread."""
from __future__ import annotations
import queue
import webbrowser
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from pathlib import Path
from . import __version__
from .localization import LanguageVariable, load_language, save_language, translate
from .router_language_diagnostics import inspect_language_inventory, web_identity_fallback_possible
from .router_language_trace import inspect_language_trace
from .router_language_export import collect_language_bundle, save_bundle
from .router_web_templates import inspect_web_templates, collect_web_templates, save_web_templates
from .router_web_assets import inspect_web_assets, collect_web_assets, save_web_assets
from .router_web_layout import inspect_web_layout, collect_web_layout, save_web_layout
from .router_web_catalog import inspect_public_catalog, collect_public_catalog, save_public_catalog
from .router_xmir_audit import inspect_xmir_preflight
from .router_xmir_mountinfo import inspect_mount_origin
from .router_xmir_signature import inspect_signature
from .router_xmir_stock_view import inspect_stock_view
from .router_xmir_backup import collect_verified_backup, save_private_backup
from .router_xmir_uci import inspect_uci
from .router_xmir_uci_backup import collect_verified_uci_fields, save_private_uci_backup
from .router_xmir_full_uci_backup import load_verified_9g_hashes, collect_verified_full_uci, save_private_full_uci
from .router_xmir_offline_rehearsal import verify_offline_backups
from .router_xmir_live_reference import inspect_live_reference
from .router_xmir_secure_cron import inspect_secure_cron
from .router_xmir_secure_aliases import inspect_secure_aliases
from .router_xmir_secure_marker import run_marker
from .xmir_one_byte_switch import execute_switch
from .xmir_legacy_quarantine import run_quarantine
from . import xmir_safe_cleanup_v78
from . import embedded_ruen_v11
from .ruen_originals_backup import backup_originals
from .ruen_live_rebase import rebase_private_9aa
from .ruen_trial_9ac import trial_start, trial_cancel
from .ruen_screen_backup_9ad import backup_screen_templates
from .ruen_screen_rebase_9ae import rebase_9ad
from .ruen_v7_trial_9af import trial_start as trial_v7_start, trial_cancel as trial_v7_cancel
from .ruen_v7_state_probe import inspect as inspect_v7_state
from .ruen_v7_preflight_9af_fix2 import inspect as inspect_v7_preflight_fix2
from .core import SafetyError, root_password, validate_target
from . import ruen_project, ruen_v8_rebase, ruen_v8_trial, ruen_v8_state_probe
from . import ruen_v9_rebase, ruen_v9_trial, ruen_v9_state_probe
from . import ruen_v10_rebase, ruen_v10_trial, ruen_v10_state_probe, ruen_v11_rebase, ruen_v11_trial, ruen_v11_state_probe, ruen_v11_live_probe, ruen_v11_ram_cleanup, ruen_persistent_readiness, ruen_persistent_detail_f3, ruen_permanent_budget_f4, ruen_v11_persistent_review_f7, ruen_v11_boot_lab_f8, ruen_v11_boot_evidence_f9, ruen_v11_service_topology_f10, ruen_v11_boot_policy_f10, ruen_v11_boot_backing_f11, ruen_v11_etc_backing_f12, ruen_v11_cron_candidate_f13, ruen_v11_recovery_gate_f14, ruen_v11_recovery_paths_f15, ruen_v11_oem_recovery_docs_f16, ruen_v11_local_evidence_f17, ruen_v11_persistent_f18, ruen_v11_boot_repair_f19, ruen_v11_clean_release
from .router import RouterWeb
from .ssh_client import SSHSession, HostKeyStore
from .stage import tcp_open, activate, probe_ssh_banner
from .ssh_persistence import inspect_ssh_boot
from .ssh_persist_action import install_persistent_ssh, uninstall_persistent_ssh, inspect_persistent_ssh_state
from .backup import backup_all, inspect_backup, canonical_partition_name
from .topology import inspect_topology
from .flash_health import inspect_flash_health
from .mount_usage import inspect_mount_usage
from .ubi_live import inspect_live_ubi
from .data_backup_preflight import inspect_data_backup_preflight
from .data_backup_strategy import inspect_data_strategy, data_strategy_fault
from .data_tar_fixture import inspect_tar_fixture
from .ubi_root_probe import probe_ubi_root_page
from .ubi_root_backup import backup_ubi_root
from .boot_flags import inspect_boot_flags
from .nand_tools import inspect_nand_tools
from .nand_capabilities import inspect_nand_capabilities
from .nand_page_probe import probe_mtd20_page
from .nand_mtd20_backup import backup_mtd20
from .nand_mtd22_backup import backup_mtd22
from .diagnostics import check_web_admin
from .root_probe import probe_root
from .recovery_preflight import check_recovery_readiness
from .recovery_key_test import trial_ssh_key
from .recovery_password import recover_root_password, candidate_for_recovery
from .recovery_key_diagnostics import inspect_key_rejection

BG = '#101923'
PANEL = '#182632'
FIELD = '#213343'
FG = '#EAF2F7'
MUTED = '#A3B7C5'
ACCENT = '#40BFAC'
WARN = '#FFD286'
RED = '#FC8B86'


def _t(owner, value):
    # The GUI also exposes methods as unit-testable operations using lightweight
    # stand-ins; missing language state means the original Russian messages.
    variable = getattr(owner, 'language', None)
    code = variable.get() if variable is not None else 'ru'
    return translate(value, code)


def suggest_gateways() -> list[str]:
    if sys.platform != 'win32':
        return []
    try:
        proc = subprocess.run(['route', 'print', '-4'], capture_output=True,
                              text=True, timeout=5, errors='replace', creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired):
        return []
    ips = []
    for line in proc.stdout.splitlines():
        columns = line.split()
        if len(columns) >= 3 and columns[0:2] == ['0.0.0.0', '0.0.0.0']:
            try:
                ip = validate_target(columns[2])
                if ip not in ips:
                    ips.append(ip)
            except SafetyError:
                continue
    return ips


class ManagerUI(tk.Tk):
    def __init__(self, *, load_saved_preferences=True):
        super().__init__()
        # Tests and the bundled self-test must never read the owner's saved login.
        self.language = tk.StringVar(value=load_language() if load_saved_preferences else "ru")
        self.title(_t(self, 'BE6500 Root & SSH Manager  —  RN02 / 1.0.64'))
        self.geometry('1150x890')
        self.minsize(900, 700)
        self.configure(bg=BG)
        self.protocol('WM_DELETE_WINDOW', self._close)
        self.q = queue.Queue()
        self.cancel = threading.Event()
        self.busy = False
        self.web = None
        self.ssh = None
        self.current_ip = None
        self.ssh_port_open = False
        self.ssh_ready = False
        self.ssh_persist_state = 'unknown'  # evidence checked via root SSH, not TCP
        self.backup_path = None
        self.backup_plan = None
        self.topology = None
        self.backup_scope = tk.StringVar(value='critical')
        self.backup_description = LanguageVariable(self, value='Сначала проверьте root и получите список разделов.')
        self.advanced_open = False
        self.ip = tk.StringVar(value='192.168.31.1')
        self.web_password = tk.StringVar()
        self.show_web_password = tk.BooleanVar(value=False)
        self.project_path = ""  # user chooses private RU/EN ZIP for each installation
        self.sn = tk.StringVar()
        self.root_mode = tk.StringVar(value='sn')
        self.root_custom = tk.StringVar()
        self.root_derived = tk.StringVar()  # locally derived; never logged or saved
        self.show_sn_root = tk.BooleanVar(value=False)
        self.show_custom_root = tk.BooleanVar(value=False)
        self.recovery_open = False
        self.recovery_mode = tk.StringVar(value='sn')
        self.recovery_new = tk.StringVar()
        self.recovery_new_confirm = tk.StringVar()
        self.show_recovery_new = tk.BooleanVar(value=False)
        self.show_recovery_confirm = tk.BooleanVar(value=False)
        self.delete_notice_text = LanguageVariable(self, value='')
        self.recovery_result = None  # diagnostics only; invalidated on device changes
        self.recovery_context = None
        self.sn.trace_add('write', self._refresh_derived_root_password)
        self.recovery_mode.trace_add('write', lambda *_: self._update_recovery_password_fields())
        self.legacy = tk.BooleanVar(value=False)
        self.status = LanguageVariable(self, value='Устройство не проверено')
        self.fw = LanguageVariable(self, value='Ожидается проверка')
        self.root_state = LanguageVariable(self, value='Root: вход не проверен')
        self.persist_state = LanguageVariable(self, value='Постоянный SSH: не проверен')
        self.progress_value = tk.DoubleVar(value=0)
        self._log_records = []
        self._style()
        self._layout()
        self._update_root_input_mode()
        self._update_recovery_password_fields()
        self._login_ip = self.ip.get().strip()
        self.ip.trace_add('write', self._clear_login_on_ip_change)
        self._poll_after = self.after(100, self._poll)

    def _style(self):
        st = ttk.Style(self)
        st.theme_use('clam')
        st.configure('TFrame', background=BG)
        st.configure('Panel.TFrame', background=PANEL)
        st.configure('TLabel', background=BG, foreground=FG, font=('Segoe UI', 10))
        st.configure('Muted.TLabel', background=BG, foreground=MUTED, font=('Segoe UI', 9))
        st.configure('Panel.TLabel', background=PANEL, foreground=FG, font=('Segoe UI', 10))
        st.configure('PanelMuted.TLabel', background=PANEL, foreground=MUTED, font=('Segoe UI', 9))
        st.configure('BigNotice.TLabel', background=PANEL, foreground=ACCENT, font=('Segoe UI Semibold', 13))
        st.configure('Head.TLabel', background=BG, foreground=FG, font=('Segoe UI Semibold', 21))
        st.configure('Subhead.TLabel', background=BG, foreground=ACCENT, font=('Segoe UI Semibold', 11))
        st.configure('TEntry', fieldbackground=FIELD, foreground=FG, insertcolor=FG, padding=8)
        st.configure('TCombobox', fieldbackground=FIELD, background=FIELD, foreground=FG, padding=6)
        st.map('TCombobox', fieldbackground=[('readonly', FIELD)])
        st.configure('TButton', padding=(12, 10), background=FIELD, foreground=FG, font=('Segoe UI Semibold', 10))
        st.configure('Recovery.TButton', padding=(12, 10), background=FIELD,
                     foreground=FG, font=('Segoe UI Semibold', 12))
        st.map('TButton', background=[('active', '#2B4859')])
        st.configure('Accent.TButton', background=ACCENT, foreground=BG)
        st.map('Accent.TButton', background=[('active', '#70DACC'), ('disabled', '#345750')])
        st.configure('TCheckbutton', background=PANEL, foreground=FG, font=('Segoe UI', 9))
        # Inactive reveal is plain subdued text, not a disabled checkbox with a
        # high-contrast square rendered by Windows/clam.
        st.configure('InactiveReveal.TLabel', background=PANEL, foreground='#8597A5',
                     font=('Segoe UI', 9))
        st.configure('TRadiobutton', background=PANEL, foreground=FG)
        st.configure('Horizontal.TProgressbar', troughcolor=FIELD, background=ACCENT, borderwidth=0)

    def _layout(self):
        top = ttk.Frame(self)
        top.pack(fill='x', padx=28, pady=(21, 10))
        header = ttk.Frame(top)
        header.pack(fill='x')
        ttk.Label(header, text=_t(self, 'BE6500  /  Root & SSH'),
                  style='Head.TLabel').pack(side='left', anchor='w')
        actions = ttk.Frame(header)
        actions.pack(side='right', anchor='e')
        self.language_switches = []
        for label, value in (('RU', 'ru'), ('EN', 'en')):
            control = ttk.Radiobutton(actions, text=label,
                        variable=self.language, value=value,
                        command=self._switch_language)
            control.pack(side='left', padx=(4,0))
            self.language_switches.append(control)
        self.btn_help = ttk.Button(actions, text='?', width=3,
                                   command=self._open_help)
        self.btn_help.pack(side='left', padx=(10,0))
        ttk.Label(top, text=_t(self, 'Безопасный менеджер доступа • только Xiaomi RN02 • MiWiFi 1.0.64'),
                  style='Muted.TLabel').pack(anchor='w', pady=(4,0))
        main = ttk.Frame(self)
        main.pack(fill='both', expand=True, padx=28, pady=8)
        left_holder = ttk.Frame(main, style='Panel.TFrame')
        left_holder.pack(side='left', fill='both', expand=True)
        scroller = tk.Canvas(left_holder, bg=PANEL, highlightthickness=0, borderwidth=0)
        scrollbar = ttk.Scrollbar(left_holder, orient='vertical', command=scroller.yview)
        scroller.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        scroller.pack(side='left', fill='both', expand=True)
        left = ttk.Frame(scroller, style='Panel.TFrame', padding=18)
        left_window = scroller.create_window((0,0), window=left, anchor='nw')
        left.bind('<Configure>', lambda e: scroller.configure(scrollregion=scroller.bbox('all')))
        scroller.bind('<Configure>', lambda e: scroller.itemconfigure(left_window, width=e.width))
        left_holder.bind('<Enter>', lambda e: scroller.bind_all('<MouseWheel>',
                           lambda ev: scroller.yview_scroll(int(-ev.delta/120), 'units')))
        left_holder.bind('<Leave>', lambda e: scroller.unbind_all('<MouseWheel>'))
        right = ttk.Frame(main, style='Panel.TFrame', padding=18)
        right.pack(side='left', fill='both', expand=True, padx=(14,0))

        ttk.Label(left, text=_t(self, '01  Подключение'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0, 11))
        ttk.Label(left, text=_t(self, 'IP-адрес роутера (можно изменить)'), style='PanelMuted.TLabel').pack(anchor='w')
        iprow = ttk.Frame(left, style='Panel.TFrame')
        iprow.pack(fill='x', pady=(4,10))
        ttk.Entry(iprow, textvariable=self.ip).pack(side='left', fill='x', expand=True)
        ttk.Button(iprow, text=_t(self, 'Авто IP'), command=self._auto_ip).pack(side='left', padx=(7,0))
        ttk.Label(left, text=_t(self, 'Пароль веб-администратора (не Wi-Fi)'), style='PanelMuted.TLabel').pack(anchor='w')
        admin_row = ttk.Frame(left, style='Panel.TFrame')
        admin_row.pack(fill='x', pady=(4,8))
        self.web_password_entry = ttk.Entry(admin_row, textvariable=self.web_password, show='•', width=24)
        self.web_password_entry.pack(side='left', fill='x', expand=True)
        ttk.Checkbutton(admin_row, text=_t(self, 'Показать'), variable=self.show_web_password,
                        command=self._toggle_web_password_visibility).pack(side='left', padx=(8,0))
        self._toggle_web_password_visibility()
        self.btn_diag = ttk.Button(left, text=_t(self, '1. Проверить роутер'), command=self._diagnose,
                                   style='Accent.TButton')
        self.btn_diag.pack(fill='x', pady=(10,0))
        ttk.Separator(left, orient='horizontal').pack(fill='x', pady=18)

        ttk.Label(left, text=_t(self, '02  Root-авторизация'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        # Each authentication choice sits with its own field and reveal control.
        # These are local widgets only; changing visibility never contacts the router.
        ttk.Radiobutton(left, text=_t(self, 'По серийному номеру SN'), variable=self.root_mode,
                        value='sn', command=self._update_root_input_mode).pack(anchor='w')
        ttk.Label(left, text=_t(self, 'SN с наклейки (сохраняйте символ /, если есть)'),
                  style='PanelMuted.TLabel').pack(anchor='w', pady=(8,0))
        self.sn_entry = ttk.Entry(left, textvariable=self.sn)
        self.sn_entry.pack(fill='x', pady=(3,7))
        ttk.Label(left, text=_t(self, 'Вычисленный исходный root-пароль'),
                  style='PanelMuted.TLabel').pack(anchor='w')
        sn_pwd_row = ttk.Frame(left, style='Panel.TFrame')
        sn_pwd_row.pack(fill='x', pady=(3,5))
        self.sn_root_entry = ttk.Entry(sn_pwd_row, textvariable=self.root_derived,
                                       show='•', state='readonly')
        self.sn_root_entry.pack(side='left', fill='x', expand=True)
        self.sn_reveal = ttk.Checkbutton(sn_pwd_row, text=_t(self, 'Показать'),
                                         variable=self.show_sn_root,
                                         command=self._toggle_sn_root_visibility)
        self.sn_reveal.pack(side='left', padx=(8,0))
        self.sn_reveal_inactive = ttk.Label(sn_pwd_row, text=_t(self, 'Показать'),
                                             style='InactiveReveal.TLabel')
        ttk.Separator(left, orient='horizontal').pack(fill='x', pady=(10,11))
        ttk.Radiobutton(left, text=_t(self, 'Ранее изменённый пароль root'),
                        variable=self.root_mode, value='custom',
                        command=self._update_root_input_mode).pack(anchor='w')
        custom_row = ttk.Frame(left, style='Panel.TFrame')
        custom_row.pack(fill='x', pady=(7,13))
        self.root_custom_entry = ttk.Entry(custom_row, textvariable=self.root_custom, show='•')
        self.root_custom_entry.pack(side='left', fill='x', expand=True)
        self.custom_reveal = ttk.Checkbutton(custom_row, text=_t(self, 'Показать'),
                                             variable=self.show_custom_root,
                                             command=self._toggle_custom_root_visibility)
        self.custom_reveal.pack(side='left', padx=(8,0))
        self.custom_reveal_inactive = ttk.Label(custom_row, text=_t(self, 'Показать'),
                                                 style='InactiveReveal.TLabel')
        self.btn_root = ttk.Button(left, text=_t(self, '2. Проверить вход root по SSH'), command=self._verify_ssh)
        self.btn_root.pack(fill='x', pady=(0,7))
        self.btn_recovery = ttk.Button(left, text=_t(self, '▸ Забыли пароль root?'),
                                        style='Recovery.TButton', command=self._toggle_recovery)
        self.btn_recovery.pack(fill='x', pady=(0,7))
        self.recovery_panel = ttk.Frame(left, style='Panel.TFrame')
        ttk.Label(self.recovery_panel, text=_t(self, 'Восстановление доступа root'),
                  style='Panel.TLabel', font=('Segoe UI Semibold', 10)).pack(anchor='w', pady=(6,6))
        ttk.Radiobutton(self.recovery_panel, text=_t(self, 'Вернуть пароль по SN'),
                        variable=self.recovery_mode, value='sn').pack(anchor='w', pady=(0,4))
        self.recovery_new_radio = ttk.Radiobutton(
            self.recovery_panel, text=_t(self, 'Задать новый пароль root'),
            variable=self.recovery_mode, value='new',
            command=self._update_recovery_password_fields)
        self.recovery_new_radio.pack(anchor='w', pady=(0,7))
        self.recovery_new_fields = ttk.Frame(self.recovery_panel, style='Panel.TFrame')
        ttk.Label(self.recovery_new_fields, text=_t(self, 'Новый пароль (12–64 символа)'),
                  style='PanelMuted.TLabel').pack(anchor='w')
        new_row = ttk.Frame(self.recovery_new_fields, style='Panel.TFrame')
        new_row.pack(fill='x', pady=(3,5))
        self.recovery_new_entry = ttk.Entry(new_row, textvariable=self.recovery_new, show='•')
        self.recovery_new_entry.pack(side='left', fill='x', expand=True)
        ttk.Checkbutton(new_row, text=_t(self, 'Показать'), variable=self.show_recovery_new,
                        command=self._toggle_recovery_visibility).pack(side='left', padx=(8,0))
        ttk.Label(self.recovery_new_fields, text=_t(self, 'Повторите новый пароль'),
                  style='PanelMuted.TLabel').pack(anchor='w')
        confirm_row = ttk.Frame(self.recovery_new_fields, style='Panel.TFrame')
        confirm_row.pack(fill='x', pady=(3,7))
        self.recovery_confirm_entry = ttk.Entry(confirm_row, textvariable=self.recovery_new_confirm, show='•')
        self.recovery_confirm_entry.pack(side='left', fill='x', expand=True)
        ttk.Checkbutton(confirm_row, text=_t(self, 'Показать'), variable=self.show_recovery_confirm,
                        command=self._toggle_recovery_visibility).pack(side='left', padx=(8,0))
        ttk.Label(self.recovery_panel,
                  text=_t(self, 'Перед восстановлением введите SN и веб-пароль. Защитные проверки '
                       'будут выполнены автоматически; изменение root-пароля требует '
                       'отдельного подтверждения. Временный SSH-ключ будет удалён.'),
                  style='PanelMuted.TLabel', wraplength=395,
                  justify='left').pack(anchor='w', pady=(0,8))
        self.btn_recovery_check = ttk.Button(
            self.recovery_panel, text=_t(self, 'Проверить возможность восстановления'),
            command=self._check_recovery)
        # Internal safety preflight now runs automatically inside password recovery.
        # Kept as an unmounted diagnostic control for regression tests.
        self.btn_key_trial = ttk.Button(
            self.recovery_panel, text=_t(self, 'Проверить старый RSA (однократно)'),
            command=self._check_key_trial, state='disabled')
        # Retired trial control: handler retained but not exposed in main UI.
        self.btn_key_diagnostic = ttk.Button(
            self.recovery_panel, text=_t(self, 'Диагностика ключей Dropbear (без записи)'),
            command=self._check_key_rejection, state='disabled')
        # Retired Dropbear diagnostic control: handler retained in source.
        self.btn_password_recover = ttk.Button(
            self.recovery_panel, text=_t(self, 'Восстановить пароль root (с подтверждением)'),
            command=self._restore_root_password, state='disabled')
        self.btn_password_recover.pack(fill='x', pady=(0,8))
        self.recovery_status = LanguageVariable(self, value='Восстановление ещё не выполнялось.')
        ttk.Label(self.recovery_panel, textvariable=self.recovery_status,
                  style='PanelMuted.TLabel', wraplength=395,
                  justify='left').pack(anchor='w', pady=(0,8))
        self.btn_ssh_boot = ttk.Button(left, text=_t(self, 'Проверить автозапуск SSH (без изменений)'),
                                           command=self._inspect_ssh_boot, state='disabled')
        self.btn_ssh_boot.pack(fill='x', pady=(0,7))
        self.btn_ssh_install = ttk.Button(left, text=_t(self, 'Сделать SSH постоянным (с подтверждением)'),
                                          command=self._install_ssh_persistence, state='disabled')
        self.btn_ssh_install.pack(fill='x', pady=(0,7))
        self.btn_ssh_remove = ttk.Button(left, text=_t(self, 'Отменить постоянный SSH (только наш механизм)'),
                                         command=self._remove_ssh_persistence, state='disabled')
        self.btn_ssh_remove.pack(fill='x', pady=(0,7))
        self.btn_activate = ttk.Button(left, text=_t(self, 'Временно включить SSH (только если выключен)'), command=self._activate)
        self.btn_activate.pack(fill='x')
        ttk.Separator(left, orient='horizontal').pack(fill='x', pady=18)
        ttk.Label(left, text=_t(self, '03  Диагностика NAND/UBI'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,9))
        self.btn_flash_health = ttk.Button(left, text=_t(self, 'Диагностика и проверка NAND/UBI'),
                                           command=self._inspect_nand_compact, state='disabled')
        self.btn_flash_health.pack(fill='x', pady=(0,7))
        ttk.Separator(left, orient='horizontal').pack(fill='x', pady=18)
        ttk.Label(left, text=_t(self, '04  Локализация RU/EN'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,9))
        self.btn_ruen_install = ttk.Button(left, text=_t(self, 'Установить локализацию'),
                    command=self._install_locale, state='disabled')
        self.btn_ruen_install.pack(fill='x', pady=(0,7))
        self.btn_ruen_delete = ttk.Button(left, text=_t(self, 'Удалить локализацию'),
                    command=self._delete_locale, state='disabled')
        self.btn_ruen_delete.pack(fill='x', pady=(0,7))
        ttk.Label(left, text=_t(self, 'Язык переключается в веб-интерфейсе роутера.'),
                  style='PanelMuted.TLabel', wraplength=390).pack(anchor='w', pady=(0,10))
        ttk.Separator(left, orient='horizontal').pack(fill='x', pady=17)
        # Only small original SSH-service tools remain in the expandable panel.
        self.advanced_panel = ttk.Frame(left, style='Panel.TFrame')
        self.btn_advanced = ttk.Button(left, text=_t(self, '▸ Дополнительно: доступ SSH'),
                                        command=self._toggle_advanced)
        self.btn_advanced.pack(fill='x')
        self.btn_xmir_cleanup = ttk.Button(self.advanced_panel, text=_t(self, 'Удалить остатки XMiR Patcher'),
                              command=self._cleanup_xmir_v78)
        self.btn_xmir_cleanup.pack(fill='x', pady=(9,7))
        self.btn_web = ttk.Button(self.advanced_panel, text=_t(self, 'Проверить вход веб-администратора'),
                                  command=self._check_web_login)
        self.btn_web.pack(fill='x', pady=(0,7))
        self.btn_reset_key = ttk.Button(self.advanced_panel, text=_t(self, 'Сброс доверия к SSH-ключу'),
                                         command=self._reset_host_key)
        self.btn_reset_key.pack(fill='x', pady=(0,7))
        # The legacy experimental controls are not created. Their safe internal
        # helpers remain source-compatible but cannot be invoked from the UI.
        ttk.Label(right, text=_t(self, 'Статус и защита'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,14))
        ttk.Label(right, textvariable=self.status, style='Panel.TLabel',
                  wraplength=390).pack(anchor='w')
        ttk.Label(right, textvariable=self.fw, style='PanelMuted.TLabel').pack(anchor='w', pady=(5,7))
        ttk.Label(right, textvariable=self.root_state, style='Panel.TLabel').pack(anchor='w', pady=(0,4))
        ttk.Label(right, textvariable=self.persist_state, style='PanelMuted.TLabel', wraplength=390).pack(anchor='w', pady=(0,14))
        ttk.Progressbar(right, variable=self.progress_value, maximum=100).pack(fill='x', pady=(0,18))
        self.delete_notice = ttk.Label(right, textvariable=self.delete_notice_text,
                                        style='BigNotice.TLabel', wraplength=510,
                                        justify='left')
        for text in ('✓ Точная проверка RN02 и 1.0.64',
                     '✓ Ни одного обхода проверки модели',
                     '✓ SSH host key не заменяется',
                     '✓ Никаких записей в MTD',
                     '✓ Автозапуск SSH не включается автоматически'):
            ttk.Label(right, text=_t(self, text), style='PanelMuted.TLabel').pack(anchor='w', pady=3)
        self.log_heading = ttk.Label(right, text=_t(self, 'Журнал (без паролей и SN)'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 11))
        self.log_heading.pack(anchor='w', pady=(14,6))
        logframe = ttk.Frame(right, style='Panel.TFrame')
        logframe.pack(fill='both', expand=True)
        self.logbox = tk.Text(logframe, bg='#0F1B25', fg='#BDD4E0', insertbackground=FG,
                              font=('Consolas', 9), borderwidth=0, wrap='word', state='disabled',
                              padx=11, pady=9, height=8)
        self.logbox.pack(fill='both', expand=True)
        utility = ttk.Frame(right, style='Panel.TFrame')
        utility.pack(fill='x', pady=(9,0))
        ttk.Button(utility,text=_t(self, 'Экспорт журнала'),command=self._export_log).pack(side='left',fill='x',expand=True)
        self.btn_cancel = ttk.Button(right, text=_t(self, 'Прервать текущую операцию'), command=self._cancel)
        self.btn_cancel.pack(fill='x', pady=(9,0))
        foot = ttk.Frame(self)
        foot.pack(fill='x', padx=28, pady=(0,14))
        ttk.Label(foot, text=_t(self, f'{__version__} • тестовая версия, не для массового использования'),
                  style='Muted.TLabel').pack(side='left')
        ttk.Label(foot, text=_t(self, 'Только собственное устройство • риск потери гарантии'),
                  style='Muted.TLabel').pack(side='right')
        self._toggle_recovery_visibility()
        self._buttons()
        self._log('Готово. Сначала выполните диагностику. Изменений на роутере нет.')

    def _(self, value):
        return translate(value, self.language.get())

    def _log(self, msg):
        if not isinstance(msg, str):
            msg = str(msg)
        self._log_records.append(msg)
        if len(self._log_records) > 1100:
            del self._log_records[:100]
        self.logbox.configure(state='normal')
        self.logbox.insert('end', _t(self, msg) + '\n')
        self.logbox.see('end')
        if int(self.logbox.index('end-1c').split('.')[0]) > 1200:
            self.logbox.delete('1.0','101.0')
        self.logbox.configure(state='disabled')

    def _switch_language(self):
        """Rebuild widgets only; never replace session, password vars or task state."""
        if self.busy:
            return
        old_recovery, old_advanced = self.recovery_open, self.advanced_open
        raw_log = list(self._log_records)
        self.recovery_open = False
        self.advanced_open = False
        # Recreate labels/buttons on the UI thread; preserve every Tk variable.
        for child in self.winfo_children():
            child.destroy()
        self.title(_t(self, 'BE6500 Root & SSH Manager  —  RN02 / 1.0.64'))
        self._layout()
        self._log_records = raw_log
        self.logbox.configure(state='normal')
        self.logbox.delete('1.0', 'end')
        self.logbox.insert('end', ''.join(_t(self, line) + '\n' for line in raw_log))
        self.logbox.see('end')
        self.logbox.configure(state='disabled')
        self.status.refresh()
        self.fw.refresh()
        self.root_state.refresh()
        self.persist_state.refresh()
        self.backup_description.refresh()
        self.recovery_status.refresh()
        self._update_root_input_mode()
        self._update_recovery_password_fields()
        if old_recovery:
            self._toggle_recovery()
        if old_advanced:
            self._toggle_advanced()
        self._buttons()
        save_language(self.language.get())

    def _open_help(self):
        """Open the shipped offline guide, never a website or network URL."""
        base = (Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False)
                else Path(__file__).resolve().parents[1])
        name = 'README_' + ('EN' if self.language.get() == 'en' else 'RU')
        for suffix in ('.html', '.txt'):
            path = base / (name + suffix)
            if path.is_file():
                if not webbrowser.open(path.as_uri()):
                    messagebox.showwarning(_t(self, 'Справка'), _t(self, 'Не удалось открыть инструкцию.'))
                return
        messagebox.showwarning(_t(self, 'Справка'), _t(self, 'Файлы инструкции отсутствуют рядом с программой.'))

    def _buttons(self):
        for control in self.language_switches:
            control.config(state='disabled' if self.busy else 'normal')
        self.btn_diag.config(state='disabled' if self.busy else 'normal')
        session_ok = (not self.busy and self.web and
                      self.current_ip == self.ip.get().strip())
        self.btn_web.config(state='normal' if session_ok else 'disabled')
        self.btn_activate.config(state='normal' if session_ok and not self.ssh_port_open else 'disabled')
        self.btn_root.config(state='normal' if session_ok and self.ssh_port_open else 'disabled')
        self.btn_recovery.config(state='normal' if session_ok and not self.ssh_ready else 'disabled')
        self.btn_recovery_check.config(state='normal' if session_ok and self.ssh_port_open
                                       and not self.ssh_ready else 'disabled')
        self.btn_key_trial.config(state='normal' if session_ok and self.ssh_port_open
                                  and not self.ssh_ready and self.recovery_result is not None and
                                  self.recovery_result.can_consider_recovery and
                                  self.recovery_context == (self.current_ip, self.sn.get().strip())
                                  else 'disabled')
        self.btn_key_diagnostic.config(state='normal' if session_ok and self.ssh_port_open
                                       and not self.ssh_ready and self.recovery_result is not None and
                                       self.recovery_result.can_consider_recovery and
                                       self.recovery_context == (self.current_ip, self.sn.get().strip())
                                       else 'disabled')
        self.btn_password_recover.config(state='normal' if session_ok and self.ssh_port_open
                                         and not self.ssh_ready else 'disabled')
        self.btn_ssh_boot.config(state='normal' if session_ok and self.ssh_ready else 'disabled')
        persist = session_ok and self.ssh_ready and self.ssh is not None
        self.btn_ssh_install.config(state='normal' if persist and self.ssh_persist_state != 'ours' else 'disabled')
        self.btn_ssh_remove.config(state='normal' if persist else 'disabled')
        locale = bool(persist and (getattr(self.ssh,'verified',False)
                                  or web_identity_fallback_possible(self.ssh,self.web)))
        self.btn_ruen_install.config(state='normal' if locale else 'disabled')
        self.btn_ruen_delete.config(state='normal' if locale else 'disabled')
        self.btn_xmir_cleanup.config(state='normal' if locale else 'disabled')
        self.btn_flash_health.config(state='normal' if persist else 'disabled')
        self.btn_advanced.config(state='disabled' if self.busy else 'normal')
        self.btn_reset_key.config(state='normal' if session_ok else 'disabled')
        self.btn_cancel.config(state='normal' if self.busy else 'disabled')

    def _toggle_advanced(self):
        if self.busy:
            return
        self.advanced_open = not self.advanced_open
        if self.advanced_open:
            self.advanced_panel.pack(fill='x', pady=(2,6))
        else:
            self.advanced_panel.pack_forget()
        self.btn_advanced.configure(text=_t(self, ('▾' if self.advanced_open else '▸')
                                    + ' Дополнительно: доступ SSH'))

    def _toggle_recovery(self):
        if self.busy:
            return
        self.recovery_open = not self.recovery_open
        if self.recovery_open:
            # Explicit pack order: the panel is created before section 03 but
            # normally packed only after a click. Without 'after', Tk places it
            # at the end of the entire column, below section 03.
            self.recovery_panel.pack(after=self.btn_recovery, fill='x', pady=(0,9))
        else:
            self.recovery_panel.pack_forget()
        self.btn_recovery.configure(text=_t(self, ('▾' if self.recovery_open else '▸')
                                    + ' Забыли пароль root?'))
        self._update_root_input_mode()

    def _update_recovery_password_fields(self):
        if self.recovery_mode.get() == 'new':
            self.recovery_new_fields.pack(after=self.recovery_new_radio, fill='x', pady=(0,7))
        else:
            self.recovery_new_fields.pack_forget()
            self.recovery_new.set('')
            self.recovery_new_confirm.set('')

    def _restore_root_password(self):
        """Explicitly confirmed password recovery; SSH key cleanup is mandatory."""
        if (self.busy or not self.web or self.current_ip != self.ip.get().strip() or
                not self.ssh_port_open or self.ssh_ready):
            messagebox.showwarning(_t(self, 'Восстановление root'),
                _t(self, 'Сначала проверьте роутер и откройте SSH для текущего IP.'), parent=self)
            return
        admin_password = self.web_password.get()
        if not admin_password:
            messagebox.showwarning(_t(self, 'Восстановление root'),
                _t(self, 'Повторно введите пароль веб-администратора в разделе 01.'), parent=self)
            return
        mode = self.recovery_mode.get()
        serial = self.sn.get().strip()
        entered = self.recovery_new.get() if mode == 'new' else ''
        if mode == 'new' and entered != self.recovery_new_confirm.get():
            messagebox.showwarning(_t(self, 'Новый пароль'), _t(self, 'Два введённых пароля не совпадают.'), parent=self)
            return
        try:
            candidate_for_recovery(serial, mode, entered)
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Пароль'), _t(self, str(exc)), parent=self)
            return
        warn = ('Восстановление пароля root по SN.' if mode == 'sn'
                else 'Задать указанный новый пароль root.')
        if mode == 'sn':
            warn += ('\n\nПАРОЛЬ ПО SN ПРЕДСКАЗУЕМ. После восстановления '
                     'рекомендуется задать свой более надёжный пароль.')
        warn += ('\n\nНа вашем RN02 / 1.0.64 будет однократно установлен временный '
                 'SSH-ключ и временно ограничена запись в /etc для совместимости с Dropbear. '
                 'Предварительная веб-проверка может затронуть MAC-фильтр или журнал. '
                 'Для входа по ключу применяется устаревшая RSA/SHA-1 подпись '
                 'только на доверенной локальной сети.\n\n'
                 'Команда passwd root изменит пароль. Затем отдельным SSH-входом '
                 'будет проверено новое значение; после этого ключ и права /etc '
                 'попытаемся восстановить. Откат старого пароля НЕВОЗМОЖЕН, поскольку '
                 'он неизвестен. При сбое пароль может оказаться изменённым, '
                 'даже если проверка не завершится.\n\n'
                 'Не выключайте питание. После запуска passwd прерывание не отменяет '
                 'уже начатую запись. Никаких автоматических повторов. '
                 'Разрешить ОДНУ смену пароля root?')
        if not messagebox.askyesno(_t(self, 'Изменение пароля root — подтверждение'), _t(self, warn), parent=self):
            return
        web = self.web
        self.recovery_result = None  # authorize a single attempt only
        self.recovery_context = None
        self.recovery_new.set('')
        self.recovery_new_confirm.set('')
        self.recovery_status.set('Восстановление выполняется; не выключайте роутер…')
        def operation():
            # The retired diagnostic button used to establish this prerequisite.
            # Never bypass it: validate the SAME SN/IP in this operation before
            # uploading the temporary key or invoking passwd. One probe only.
            self.q.put(('log', 'Автоматическая проверка готовности восстановления…'))
            readiness = check_recovery_readiness(
                web, admin_password, serial, self.cancel,
                lambda msg: self.q.put(('log', msg)))
            if not readiness.can_consider_recovery:
                raise SafetyError('Автоматическая проверка не подтвердила необходимые '
                                  'условия. Пароль не менялся; операция остановлена.')
            self.q.put(('log', 'Защитные проверки завершены; начинаем подтверждённое восстановление.'))
            if self.cancel.is_set():
                raise SafetyError('Отменено после проверки; пароль не менялся.')
            return recover_root_password(web, admin_password, serial, mode, entered,
                self.cancel, self._trust, lambda msg: self.q.put(('log', msg)))
        def done(result):
            self.web_password.set('')
            self._log('Восстановление root: ' + result.detail)
            if not result.cleaned:
                msg = ('Очистка временного ключа или возврат прав /etc НЕ подтверждены. '
                       'Повторный запуск запрещён до отдельной проверки.')
                self.status.set('ВНИМАНИЕ: очистка временного доступа не подтверждена')
                self.recovery_status.set(msg)
                messagebox.showwarning(_t(self, 'Необходима проверка очистки'),
                                       _t(self, result.detail + '\n\n' + msg), parent=self)
            elif result.verified:
                self.root_mode.set('sn' if mode == 'sn' else 'custom')
                # In-memory only. Keep new credentials available for the next
                # ordinary SSH test, NEVER write to settings or logs.
                self.root_custom.set(entered if mode == 'new' else '')
                self._update_root_input_mode()
                self.root_state.set('Root: новый пароль проверен по SSH')
                self.status.set('Новый пароль root проверен; временный доступ удалён')
                self.recovery_status.set('Пароль root проверен отдельным входом; '
                                         'временный ключ и права /etc восстановлены.')
                messagebox.showinfo(_t(self, 'Пароль root восстановлен'),
                    _t(self, 'Новый пароль подтверждён отдельным SSH-входом. '
                    'Временный ключ удалён, исходные права /etc восстановлены. '
                    'Для дальнейших действий выполните обычный вход root в разделе 02.'),
                    parent=self)
            else:
                self.status.set('Смена пароля не подтверждена; очистка ключа выполнена')
                self.recovery_status.set(result.detail)
                messagebox.showwarning(_t(self, 'Восстановление не подтверждено'),
                                       _t(self, result.detail), parent=self)
        self._job('Восстановление root-пароля (одна попытка)…', operation, done)

    def _check_recovery(self):
        # This build intentionally does NOT implement key injection or password change.
        if not self.web or self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Восстановление'), _t(self, 'Сначала подтвердите модель и IP роутера.'))
            return
        if self.ssh_ready:
            messagebox.showinfo(_t(self, 'Восстановление'), _t(self, 'Root уже подтверждён по SSH; восстановление не нужно.'))
            return
        if not self.ssh_port_open:
            messagebox.showwarning(_t(self, 'Восстановление'), _t(self, 'Сначала временно включите SSH.'))
            return
        admin_pwd = self.web_password.get()
        serial = self.sn.get().strip()
        if not admin_pwd:
            messagebox.showwarning(_t(self, 'Восстановление'), _t(self, 'Введите пароль веб-администратора.'))
            return
        if not serial:
            messagebox.showwarning(
                _t(self, 'Для проверки нужен SN'),
                _t(self, 'Введите серийный номер с наклейки в поле «SN с наклейки» '
                'выше, в разделе 02. Это нужно для сверки с самим роутером.\n\n'
                'Пароль root знать не требуется.'), parent=self)
            self.sn_entry.focus_set()
            return
        try:
            root_password(serial)
        except SafetyError:
            messagebox.showwarning(
                _t(self, 'Проверьте SN'),
                _t(self, 'Проверьте поле «SN с наклейки» в разделе 02: допустимы '
                'латинские буквы, цифры, /, _ и -; пробелы недопустимы.'), parent=self)
            self.sn_entry.focus_set()
            return
        if not messagebox.askyesno(_t(self, 'Диагностика восстановления'),
              _t(self, 'Проверяется только ваш BE6500 RN02 / 1.0.64.\n\n'
              'Будет выполнен ОДИН запрос к исследовательскому обработчику '
              'веб-интерфейса для чтения UID, соответствия SN, типа файла '
              'SSH-ключей и наличия команд смены пароля.\n\n'
              'Пароль root и SSH-ключи НЕ меняются. Однако сам уязвимый '
              'обработчик может затронуть MAC-фильтр или системный журнал. '
              'Автоматических повторов не будет.\n\n'
              'Согласны выполнить проверку?'), parent=self):
            return
        web = self.web
        self.recovery_result = None
        self.recovery_context = None
        self.recovery_status.set('Диагностика выполняется…')
        def operation():
            return check_recovery_readiness(web, admin_pwd, serial, self.cancel,
                         lambda msg: self.q.put(('log', msg)))
        def done(outcome):
            self.web_password.set('')
            self.recovery_result = outcome
            self.recovery_context = (web.ip, serial)
            self._log('Предварительная проверка восстановления:')
            for msg in outcome.descriptions():
                self._log(' • ' + msg)
            if outcome.can_consider_recovery:
                conclusion = ('Предпосылки подтверждены. Можно отдельно проверить '
                              'временный вход по SSH-ключу. Пароль не менялся.')
            else:
                conclusion = ('Не все предпосылки подтверждены. Восстановление '
                              'заблокировано, пароль не менялся.')
            self.recovery_status.set(conclusion)
            self.status.set('Диагностика восстановления завершена; изменений пароля нет')
            self._log(conclusion)
        self._job('Проверка готовности восстановления root…', operation, done)

    def _check_key_trial(self):
        """Opt-in legacy RSA signature trial; no password reset in this build."""
        if (not self.web or self.current_ip != self.ip.get().strip() or
                not self.ssh_port_open or self.ssh_ready):
            messagebox.showwarning(_t(self, 'Проверка SSH-ключа'),
                _t(self, 'Сначала выполните предварительную диагностику восстановления '
                'с тем же SN и IP-адресом.'), parent=self)
            return
        password = self.web_password.get()
        if not password:
            messagebox.showwarning(_t(self, 'Проверка SSH-ключа'),
                _t(self, 'Повторно введите пароль веб-администратора в разделе 01.'), parent=self)
            return
        if not messagebox.askyesno(_t(self, 'Временный SSH-ключ — изменение роутера'),
            _t(self, 'На подтверждённом RN02 / 1.0.64 будет создан временный публичный '
            'SSH-ключ root на срок до 180 секунд. Закрытый ключ останется в памяти ПК.\n\n'
            'В этой ОДНОКРАТНОЙ пробе используется устаревшая RSA/SHA-1 подпись '
            'для совместимости со старым Dropbear. Это не настройка постоянного SSH; '
            'обычные соединения менеджера не ослабляются. Пробу проводите только '
            'в доверенной локальной сети.\n\n'
            'Одновременно менеджер временно запретит запись группе и остальным '
            'для системного каталога /etc, запомнит его точные исходные права '
            'и попытается восстановить их после проверки. '
            'Это может влиять на другие системные процессы.\n\n'
            'Менеджер сохранит исходное содержимое /etc/dropbear/authorized_keys '
            'и затем попытается восстановить его без изменений. При сбое возможен '
            'остаточный ключ, изменённые права /etc и служебные файлы: очистка по таймеру '
            'НЕ гарантирована. Не выключайте роутер в процессе.\n\n'
            'Если SSH не примет ключ, будет выполнена одна попытка очистки через '
            'веб-интерфейс. Уязвимый обработчик может повлиять на MAC-фильтр/журнал. '
            'Пароль root, SSH host key, NAND и автозапуск не меняются.\n\n'
            'Выполнить ОДНУ проверку временного входа?'), parent=self):
            return
        web = self.web
        serial = self.sn.get().strip()
        self.recovery_result = None  # one readiness result authorizes one key trial
        self.recovery_context = None
        self.recovery_status.set('Проверяем совместимость RSA/SHA-1 по временному ключу…')
        def operation():
            return trial_ssh_key(web, password, serial, self.cancel, self._trust,
                                 lambda msg: self.q.put(('log', msg)), guard_etc=True,
                                 legacy_rsa_signature=True)
        def done(result):
            self.web_password.set('')
            self._log('Результат временного SSH-ключа: ' + result.detail)
            if not result.cleaned:
                warning = ('ВНИМАНИЕ: очистка ключа и/или восстановление прав /etc не подтверждены. '
                           'Не выполняйте повторный тест. Требуется отдельная '
                           'проверка прав /etc, authorized_keys и служебных файлов.')
                self.status.set('Очистка ключа или прав /etc НЕ подтверждена')
                self.recovery_status.set(warning)
                self._log(warning)
                messagebox.showwarning(_t(self, 'Требуется проверка очистки'), warning, parent=self)
            elif result.authenticated:
                self.status.set('Временный SSH-вход по ключу подтверждён; ключ удалён')
                self.recovery_status.set('Ключевой вход root подтверждён; ключ удалён, исходные права /etc восстановлены. '
                                         'Пароль root не менялся.')
                messagebox.showinfo(_t(self, 'Вход по ключу проверен'),
                    _t(self, 'Вход root по временному ключу прошёл; ключ и права /etc восстановлены. '
                    'Пароль root не менялся.'), parent=self)
            else:
                self.status.set('Тест временного ключа не пройден; очистка подтверждена')
                self.recovery_status.set('SSH-вход по временному ключу не подтверждён, '
                                         'но ключ удалён и права /etc восстановлены. Пароль не менялся.')
        self._job('Одноразовая проверка SSH-ключа root…', operation, done)

    def _check_key_rejection(self):
        '''Read-only metadata after SSH key rejection; no repeat key write.'''
        if (not self.web or self.current_ip != self.ip.get().strip() or
                not self.ssh_port_open or self.ssh_ready):
            messagebox.showwarning(_t(self, 'Диагностика SSH-ключа'),
                _t(self, 'Сначала выполните предварительную диагностику восстановления '
                'с тем же SN и IP. Повторять проверку с записью ключа не нужно.'), parent=self)
            return
        password = self.web_password.get()
        if not password:
            messagebox.showwarning(_t(self, 'Диагностика SSH-ключа'),
                _t(self, 'Введите пароль веб-администратора в разделе 01.'), parent=self)
            return
        if not messagebox.askyesno(_t(self, 'Диагностика Dropbear — без записи ключа'),
            _t(self, 'Будут проверены только права каталогов, тип и права authorized_keys, '
            'домашний каталог root, признаки параметров запущенного Dropbear, '
            'поддержка -D по справке, маркер RSA-SHA2 в бинарнике и метаданные /root/.ssh. '
            'Пароли, содержимое ключей, данные процессов не выводятся. '
            'SSH-ключи не добавляются и не изменяются.\n\n'
            'Однако диагностический веб-обработчик RN02 уязвим и может менять '
            'MAC-фильтр или журнал независимо от нашей команды. '
            'Выполнить одну диагностическую проверку?'), parent=self):
            return
        web = self.web
        serial = self.sn.get().strip()
        self.recovery_result = None
        self.recovery_context = None
        self.recovery_status.set('Проверяем настройки SSH-сервера…')
        def operation():
            return inspect_key_rejection(web, password, serial, self.cancel,
                lambda msg: self.q.put(('log', msg)))
        def done(outcome):
            self.web_password.set('')
            self._log('Диагностика отказа SSH-ключа:')
            for msg in outcome.descriptions():
                self._log(' • ' + msg)
            self.recovery_status.set('Диагностика без записи завершена. '
                                     'По этим признакам нельзя доказать поддержку RSA-ключа.')
            self.status.set('Диагностика отказа SSH-ключа завершена')
        self._job('Диагностика причины отказа SSH-ключа…', operation, done)

    def _warn_legacy(self):
        if self.legacy.get():
            if not messagebox.askyesno(_t(self, 'Небезопасная авторизация'),
                 _t(self, 'Без nonce пароль веб-администратора может передаваться по HTTP открытым текстом. '
                 'Используйте только в доверенной локальной сети. Разрешить одну такую попытку?')):
                self.legacy.set(False)

    def _auto_ip(self):
        options = suggest_gateways()
        if len(options) == 1:
            self.ip.set(options[0])
            self._log('Предложен адрес основного шлюза. Проверьте, что это именно BE6500.')
        elif not options:
            messagebox.showinfo(_t(self, 'Автоопределение'), _t(self, 'Не удалось определить шлюз. Укажите IP вручную.'))
        else:
            dialog = tk.Toplevel(self)
            dialog.title(_t(self, 'Выберите возможный шлюз'))
            dialog.configure(bg=BG)
            dialog.geometry('360x230')
            ttk.Label(dialog,text=_t(self, 'Выберите адрес вашего BE6500:')).pack(padx=18,pady=(18,10))
            lst = tk.Listbox(dialog, bg=FIELD, fg=FG, height=5)
            lst.pack(fill='both', expand=True, padx=18)
            for ip in options:
                lst.insert('end', ip)
            def choose():
                sel = lst.curselection()
                if sel:
                    self.ip.set(options[sel[0]])
                dialog.destroy()
            ttk.Button(dialog,text=_t(self, 'Использовать адрес'),command=choose).pack(pady=9)
            dialog.transient(self)
            dialog.grab_set()

    def _job(self, name, func, success):
        if self.busy:
            return
        self.busy = True
        self.cancel.clear()
        self.status.set(name)
        self.progress_value.set(0)
        self._buttons()
        self._log(name)
        def worker():
            try:
                result = func()
                self.q.put(('done', (result,success)))
            except SafetyError as exc:
                self.q.put(('error', str(exc)))
            except Exception:
                self.q.put(('error', 'Неожиданная ошибка; операция остановлена. Проверьте журнал разработчика.'))
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        self._poll_after = None
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == 'log':
                    self._log(data)
                elif kind == 'progress':
                    done,total = data
                    self.progress_value.set(min(100.0, (100 * done/total if total else 0)))
                elif kind == 'trust':
                    ip, fp, event, result = data
                    result['accepted'] = messagebox.askyesno(
                        _t(self, 'Подтверждение первого SSH host key'),
                        _t(self, f'Новый SSH-сервер по адресу {ip}.\n\nОтпечаток:\n{fp}\n\n'
                        'Если это именно ваш роутер и соединение в доверенной сети, '
                        'подтвердите ключ. При изменении ключа в дальнейшем соединение будет запрещено.'))
                    event.set()
                elif kind == 'done':
                    result, callback = data
                    self.busy = False
                    try:
                        callback(result)
                    finally:
                        self._buttons()
                elif kind == 'error':
                    self.web_password.set('')
                    self.root_custom.set('')
                    self.recovery_new.set('')
                    self.recovery_new_confirm.set('')
                    self.recovery_result = None
                    self.recovery_context = None
                    self.busy = False
                    self.status.set('Операция остановлена')
                    self._log('ОШИБКА: ' + data)
                    self._buttons()
                    messagebox.showwarning(_t(self, 'Безопасная остановка'), data)
        except queue.Empty:
            pass
        self._poll_after = self.after(100, self._poll)

    def _diagnose(self):
        try:
            ip = validate_target(self.ip.get())
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, str(exc)))
            return
        if self.ssh:
            self.ssh.close()
        self.ssh = None
        self.ssh_ready = False
        self.ssh_persist_state = 'unknown'
        self.root_state.set('Root: вход не проверен')
        self.persist_state.set('Постоянный SSH: не проверен')
        self.backup_plan = None
        self.topology = None
        self.backup_description.set('Сначала проверьте root и получите список разделов.')
        self.web = None
        self.recovery_result = None
        self.recovery_context = None
        self.recovery_status.set('Проверка ещё не выполнялась.')
        self.current_ip = ip
        def operation():
            web = RouterWeb(ip)
            identity = web.diagnose()
            port = tcp_open(ip)
            banner = probe_ssh_banner(ip) if port else None
            return web, identity, port, banner
        def done(obj):
            web, ident, port, banner = obj
            self.web = web
            self.ssh_port_open = port
            self.fw.set(f'{ident.hardware} · {ident.firmware} · {web.scheme.upper()}')
            self.status.set('Совместимость подтверждена; SSH ' + ('уже слушает' if port else 'не включён'))
            self._log('Точная модель и версия подтверждены. SSH: ' + ('порт открыт' if port else 'порт закрыт'))
            if port and banner:
                self._log('Приветствие SSH: ' + banner)
            elif port:
                self._log('Порт 22 открыт, но SSH-приветствие не получено; это ещё не подтверждение SSH.')
            if web.scheme == 'http':
                self._log('ВНИМАНИЕ: веб-интерфейс доступен по HTTP, без шифрования канала.')
        self._job('Проверка модели, прошивки и SSH…', operation, done)

    def _check_web_login(self):
        """One normal admin login, without exploit endpoint or SSH operation."""
        if not self.web or self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала повторите проверку роутера и адреса.'))
            return
        pwd = self.web_password.get()
        if not pwd:
            messagebox.showwarning(_t(self, 'Пароль'), _t(self, 'Введите пароль веб-администратора, не пароль root.'))
            return
        if self.web.scheme == 'http':
            if not messagebox.askyesno(_t(self, 'Веб-интерфейс без HTTPS'),
                    _t(self, 'Административная веб-сессия будет открыта по HTTP. '
                    'Токен сессии не шифруется при передаче. Убедитесь, что это '
                    'ваша доверенная локальная сеть. Проверить только вход администратора?')):
                return
        web = self.web
        def operation():
            return check_web_admin(web, pwd)
        def done(_):
            self.web_password.set('')
            self.status.set('Веб-администратор: вход подтверждён; SSH/root не изменялись')
            self._log('Вход веб-администратора подтверждён. Сессия очищена; '
                      'изменений пароля root, SSH и конфигурации нет.')
            self._log('Диагностика root через исследовательский обработчик пока НЕ запускалась.')
        self._job('Проверка веб-авторизации без изменения настроек…', operation, done)

    def _probe_root(self):
        """Explicitly consented one-shot research probe, not an ordinary read-only API."""
        if not self.web or self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте модель и IP роутера.'))
            return
        if self.ssh_ready:
            messagebox.showinfo(_t(self, 'Root доступен'), _t(self, 'Root-вход по SSH уже подтверждён. Экспериментальная диагностика не нужна.'))
            return
        admin_pwd = self.web_password.get()
        serial = self.sn.get().strip()
        if not admin_pwd:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Введите веб-пароль администратора ещё раз.'))
            return
        try:
            root_password(serial)  # local validation, never logged
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'SN'), _t(self, str(exc)))
            return
        if not messagebox.askyesno(_t(self, 'Экспериментальная диагностика — прочитайте'),
                _t(self, 'Проверяем ТОЛЬКО ваш BE6500 RN02 / 1.0.64.\n\n'
                'Для диагностики будет использован исследовательский обработчик '
                'веб-интерфейса с выполнением команд от root. Команды читают '
                'состояние и НЕ меняют пароль, SSH и прошивку.\n\n'
                'ВАЖНО: сам уязвимый обработчик может создавать записи в журналах '
                'или затрагивать сетевой MAC-фильтр. Полностью безвредной эту '
                'операцию считать нельзя. Будет только ОДНА попытка без автоповтора.\n\n'
                'Выполнять диагностику на собственном роутере?'), parent=self):
            return
        web = self.web
        def operation():
            return probe_root(web, admin_pwd, serial, self.cancel,
                              lambda msg: self.q.put(('log', msg)))
        def done(lines):
            self.web_password.set('')
            self.status.set('Экспериментальная диагностика root выполнена')
            self._log('Диагностический ответ получен:')
            for line in lines:
                self._log(' • ' + line)
            self._log('Это НЕ доказывает, что текущий root-пароль равен исходному. '
                      'Пароль root, SSH host key, crontab и MTD не менялись скриптом.')
        self._job('Экспериментальная диагностика root (один запрос)…', operation, done)

    def _activate(self):
        if not self.web or self.web.ip != self.current_ip or self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Адрес изменился. Повторите диагностику.'))
            return
        if tcp_open(self.current_ip):
            self.ssh_port_open = True
            self._buttons()
            messagebox.showinfo(_t(self, 'SSH работает'), _t(self, 'Порт 22 уже открыт. Проверьте вход root; повторная активация запрещена.'))
            return
        if not self.web_password.get() and not messagebox.askyesno(_t(self, 'Пустой пароль'),
             _t(self, 'Пароль веб-администратора пустой. Вы уверены, что на устройстве он не установлен?')):
            return
        if not messagebox.askyesno(_t(self, 'Подтвердите операцию'),
             _t(self, 'Будет выполнена ОДНА попытка временного включения SSH на вашем RN02 / 1.0.64. '
             'Это использует уязвимость веб-интерфейса. SSH останется доступным в локальной сети до перезагрузки; '
             'исходный пароль root вычислим по SN. Убедитесь, что порт 22 закрыт со стороны интернета. '
             'Не отключайте питание во время активации. Продолжить?')):
            return
        pwd = self.web_password.get()
        legacy = self.legacy.get()
        web = self.web
        def operation():
            try:
                web.login(pwd, allow_legacy=legacy)
                return activate(web, lambda x:self.q.put(('log',x)), self.cancel)
            finally:
                # Admin session must never remain reusable after this one attempt.
                web.token = ''
        def done(activated):
            self.web_password.set('')
            self.ssh_port_open = bool(activated)
            self.status.set('SSH-порт доступен; root-авторизация ещё не проверена')
            self._log('SSH слушает порт 22. Следующий шаг — проверить вход root.')
        self._job('Временная активация SSH…', operation, done)

    def _trust(self, ip, fp):
        evt = threading.Event()
        result = {'accepted':False}
        self.q.put(('trust', (ip,fp,evt,result)))
        while not evt.wait(0.1):
            if self.cancel.is_set():
                return False
        return result['accepted']

    def _refresh_derived_root_password(self, *_):
        """Local SN preview only; invalid/partial SN shows no computed value."""
        try:
            derived = root_password(self.sn.get().strip())
        except SafetyError:
            derived = ''
        self.root_derived.set(derived) 
        if self.recovery_result is not None:
            self.recovery_result = None
            self.recovery_context = None
            self.recovery_status.set('SN изменён: повторите предварительную диагностику.')
            self._buttons()

    def _toggle_sn_root_visibility(self):
        self.sn_root_entry.configure(show='' if self.show_sn_root.get() else '•')

    def _toggle_custom_root_visibility(self):
        self.root_custom_entry.configure(show='' if self.show_custom_root.get() else '•')

    @staticmethod
    def _display_reveal_control(checkbox, inactive_label, enabled):
        """Hide the inactive checkbox indicator; keep only muted 'Показать'."""
        if enabled:
            inactive_label.pack_forget()
            checkbox.configure(state='normal')
            checkbox.pack(side='left', padx=(8,0))
        else:
            checkbox.pack_forget()
            checkbox.configure(state='disabled')
            inactive_label.pack(side='left', padx=(32,0))

    def _update_root_input_mode(self):
        """Only selected mode is active; mask the inactive secret without erasing it."""
        use_sn = self.root_mode.get() == 'sn'
        if use_sn:
            self.show_custom_root.set(False)
            self._toggle_custom_root_visibility()
        else:
            self.show_sn_root.set(False)
            self._toggle_sn_root_visibility()
        self.sn_entry.configure(state='normal' if use_sn or self.recovery_open else 'disabled')
        self.sn_root_entry.configure(state='readonly' if use_sn else 'disabled')
        self.root_custom_entry.configure(state='disabled' if use_sn else 'normal')
        self._display_reveal_control(self.sn_reveal, self.sn_reveal_inactive, use_sn)
        self._display_reveal_control(self.custom_reveal, self.custom_reveal_inactive, not use_sn)

    def _show_root_password(self):
        """Reveal the locally derived *initial* root password only on request.

        This does not contact the router, log the secret, or persist it.
        """
        try:
            pwd = root_password(self.sn.get().strip())
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Серийный номер'), _t(self, str(exc)), parent=self)
            return

        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Исходный root-пароль по SN'))
        dialog.transient(self)
        dialog.resizable(False, False)
        dialog.configure(bg=PANEL)
        content = ttk.Frame(dialog, style='Panel.TFrame', padding=18)
        content.pack(fill='both', expand=True)
        ttk.Label(content, text=_t(self, 'Вычисленный исходный пароль root'),
                  style='Panel.TLabel', font=('Segoe UI Semibold', 11)).pack(anchor='w')
        ttk.Label(content, text=_t(self, 'Расчёт зависит от формата SN (с / или без /). Не доказано, что вычисленный пароль действующий: root-пароль могли изменить.'),
                  style='PanelMuted.TLabel', wraplength=380).pack(anchor='w', pady=(7, 12))
        pass_entry = ttk.Entry(content, width=32, show='•')
        pass_entry.insert(0, pwd)
        pass_entry.state(['readonly'])
        pass_entry.pack(fill='x', pady=(0, 8))
        revealed = tk.BooleanVar(value=False)
        def toggle():
            pass_entry.configure(show='' if revealed.get() else '•')
        ttk.Checkbutton(content, text=_t(self, 'Показать символы'), variable=revealed,
                        command=toggle).pack(anchor='w')
        ttk.Label(content, text=_t(self, 'После копирования пароль остаётся в буфере обмена до его замены.'),
                  style='PanelMuted.TLabel', wraplength=380).pack(anchor='w', pady=(11, 9))
        buttons = ttk.Frame(content, style='Panel.TFrame')
        buttons.pack(fill='x')
        def copy_secret():
            dialog.clipboard_clear()
            dialog.clipboard_append(pwd)
            # No log entry: the clipboard can be read by other local applications.
            copy_button.configure(text=_t(self, 'Скопировано'))
        copy_button = ttk.Button(buttons, text=_t(self, 'Копировать пароль'), command=copy_secret)
        copy_button.pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda event: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _verify_ssh(self):
        if not self.web or self.web.ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала повторите диагностику адреса.'))
            return
        mode = self.root_mode.get()
        sn = self.sn.get().strip()
        try:
            pwd = root_password(sn) if mode == 'sn' else self.root_custom.get()
            if not pwd:
                raise SafetyError('Введите пароль root или полный серийный номер.')
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Данные root'), _t(self, str(exc)))
            return
        ip = self.current_ip
        self.ssh_ready = False
        # No stale 'verified' status while checking another password/session.
        self.ssh_persist_state = 'unknown'
        self.root_state.set('Root: вход не проверен')
        self.persist_state.set('Постоянный SSH: не проверен')
        self.backup_plan = None
        self.topology = None
        self.backup_description.set('Сначала проверьте список разделов.')
        if self.ssh:
            self.ssh.close()
            self.ssh = None
        def operation():
            s = SSHSession(ip,pwd,self._trust)
            try:
                s.connect()
                matched = s.verify_root(sn if mode == 'sn' else '')
                try:
                    persistence = inspect_persistent_ssh_state(s)
                except Exception:
                    persistence = 'unknown'
                return s, matched, persistence
            except BaseException:
                s.close()
                raise
        def done(obj):
            sess, matched, persistence = obj
            self.ssh_persist_state = persistence
            self.ssh = sess
            self.ssh_ready = True
            self.ssh_port_open = True
            self.root_custom.set('')
            self.show_custom_root.set(False)
            self._toggle_custom_root_visibility()
            self.status.set('Root по SSH подтверждён (uid=0)')
            self.root_state.set('Root: вход по SSH подтверждён')
            self._log('SSH root подтверждён. Дополнительная проверка файла версии: '
                      + ('совпала' if matched else 'нет достаточных данных; используется веб-проверка'))
            self._report_ssh_persistence(persistence)
        self._job('Подключение к SSH и проверка root…', operation, done)

    def _report_ssh_persistence(self, state):
        if state == 'ours':
            self.persist_state.set('Постоянный SSH: наш механизм настроен')
            self._log('Постоянный SSH уже настроен нашим механизмом. Повторная установка не требуется.')
        elif state == 'free':
            self.persist_state.set('Постоянный SSH: не подтверждён')
            self._log('SSH доступен. Постоянный запуск не подтверждён; наш механизм не установлен.')
        elif state == 'occupied':
            self.persist_state.set('Постоянный SSH: обнаружена другая или неполная настройка')
            self._log('Место постоянного SSH занято либо настройка отличается от нашей. Установка запрещена.')
        else:
            self.persist_state.set('Постоянный SSH: состояние неизвестно')
            self._log('Не удалось достоверно определить состояние постоянного SSH. Установка пока запрещена.')

    def _inspect_router_languages(self):
        """Stage-1 safe scan: no router writes or import of legacy patch scripts."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_language_inventory(session, verified_web=web)
        def done(report):
            self.status.set('Следы старой RU/EN исследованы; изменений нет')
            self._log('Диагностика локализации завершена: только чтение, файлы и настройки не изменены.')
            self._show_language_inventory(report)
        self._job('Диагностика старой локализации RU/EN (только чтение)…', operation, done)

    def _inspect_router_language_trace(self):
        """Stage-2 read-only scan: revalidates stage-1 identity/root first."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_language_trace(session, verified_web=web)
        def done(report):
            self.status.set('Углублённая диагностика языков завершена; изменений нет')
            self._log('Следы RU/EN исследованы глубже: файлы, скрипт и каталоги не изменены.')
            self._show_language_inventory(
                report, title='Углублённый отчёт RU/EN (только чтение)',
                initialfile='BE6500_Language_Trace2_READONLY.txt')
        self._job('Углублённая диагностика RU/EN (только чтение)…', operation, done)

    def _export_router_language_resources(self):
        """Read only two fixed old RU/EN catalogs via verified SSH/root."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return collect_language_bundle(session, verified_web=web)
        def done(bundle):
            dest = filedialog.asksaveasfilename(
                parent=self, title=_t(self, 'Сохранить копии RU/EN только на ПК'),
                defaultextension='.zip', filetypes=[('ZIP archive','*.zip')],
                initialfile='BE6500_Old_RU_EN_Catalogs_READONLY.zip')
            if not dest:
                self._log('Экспорт RU/EN отменён пользователем; на роутере изменений нет.')
                return
            try:
                output = save_bundle(bundle,dest)
            except (OSError, SafetyError):
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить ZIP с языковыми файлами.'))
                return
            self.status.set('Старые RU/EN каталоги сохранены на ПК; роутер не изменён')
            self._log('RU/EN языковые файлы скопированы с роутера на ПК без каких-либо изменений роутера.')
            messagebox.showinfo(_t(self, 'Готово'), _t(self, 'Языковые файлы скопированы на ПК; роутер не изменён.'))
        self._job('Считывание двух старых RU/EN каталогов (только чтение)…', operation, done)

    def _inspect_router_web_templates(self):
        """Read only limited SHA-256 and lengths for seven stock LuCI templates."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_web_templates(session, verified_web=web)
        def done(result):
            self.status.set('Шаблоны проверены; файлы роутера не изменены')
            self._log('Этап 4А: прочитаны только размеры и SHA-256 разрешённых шаблонов.')
            self._show_language_inventory(result,
                title='Этап 4А — шаблоны веб-интерфейса (только чтение)',
                initialfile='BE6500_Web_Templates_Stage4A_READONLY.txt')
        self._job('Проверка шаблонов (этап 4А, только чтение)…', operation, done)

    def _export_router_web_templates(self):
        """Export only seven explicitly allowed router UI templates, never config."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
                _t(self, 'Подтверждение экспорта'),
                _t(self, 'Будут скопированы только исходные шаблоны веб-интерфейса (до 1 МиБ) на ПК. '
                    'Они могут содержать технические сведения прошивки. '
                    'Перед передачей архива другим людям проверьте его содержимое. '
                    'На роутере изменений не будет. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():
            return collect_web_templates(session, verified_web=web)
        def done(bundle):
            dest = filedialog.asksaveasfilename(
                parent=self, title=_t(self, 'Сохранить шаблоны веб-интерфейса на ПК'),
                defaultextension='.zip', filetypes=[('ZIP archive','*.zip')],
                initialfile='BE6500_Web_Templates_Stage4_READONLY.zip')
            if not dest:
                self._log('Экспорт шаблонов отменён; роутер не изменён.')
                return
            try:
                save_web_templates(bundle, dest)
            except (OSError, SafetyError):
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить архив шаблонов.'))
                return
            self.status.set('Шаблоны сохранены только на ПК; роутер не изменён')
            self._log('Этап 4Б: разрешённые шаблоны скопированы на ПК, на роутере только чтение.')
            messagebox.showinfo(_t(self, 'Готово'),
                _t(self, 'Шаблоны скопированы на ПК, роутер не изменён.'))
        self._job('Экспорт шаблонов (этап 4Б, только чтение)…', operation, done)

    def _inspect_router_web_assets(self):
        """Stage 5A: metadata-only read of 8 fixed CSS/JS resources."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_web_assets(session, verified_web=web)
        def done(report):
            self.status.set('CSS/JS проверены; на роутере изменений нет')
            self._log('Этап 5А: проверены только размеры и SHA-256 разрешённых CSS/JS.')
            self._show_language_inventory(report,
                title='Этап 5А — CSS/JS веб-интерфейса (только чтение)',
                initialfile='BE6500_Web_Assets_Stage5A_READONLY.txt')
        self._job('Проверка CSS/JS (этап 5А, только чтение)…', operation, done)

    def _export_router_web_assets(self):
        """Stage 5B: transfer fixed static resources to a user-selected PC ZIP."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
                _t(self, 'Подтверждение экспорта CSS/JS'),
                _t(self, 'На компьютер будут скопированы только до 8 фиксированных CSS/JS файлов '
                   '(до 2 МиБ). Данные могут содержать технические детали прошивки. '
                   'Проверьте содержимое перед передачей другим людям. '
                   'На роутере ничего не изменится. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():
            return collect_web_assets(session, verified_web=web)
        def done(bundle):
            dest = filedialog.asksaveasfilename(
                parent=self, title=_t(self, 'Сохранить CSS/JS на ПК'),
                defaultextension='.zip', filetypes=[('ZIP archive', '*.zip')],
                initialfile='BE6500_Web_Assets_Stage5_READONLY.zip')
            if not dest:
                self._log('Экспорт CSS/JS отменён пользователем; на роутере изменений нет.')
                return
            try:
                save_web_assets(bundle, dest)
            except (OSError, SafetyError):
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить ZIP с CSS/JS ресурсами.'))
                return
            self.status.set('CSS/JS сохранены на ПК; роутер не изменён')
            self._log('Этап 5Б: проверенные CSS/JS скопированы на компьютер.')
            messagebox.showinfo(_t(self, 'Готово'),
                _t(self, 'CSS/JS скопированы на ПК; роутер не изменён.'))
        self._job('Экспорт CSS/JS (этап 5Б, только чтение)…', operation, done)

    def _inspect_router_web_layout(self):
        """Stage 6A: only metadata for one fixed layout.css path; no writes."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_web_layout(session, verified_web=web)
        def done(report):
            self.status.set('layout.css проверен; роутер не изменён')
            self._log('Этап 6А: размер и SHA-256 layout.css, без копирования.')
            self._show_language_inventory(report,
                title='Этап 6А — layout.css (только чтение)',
                initialfile='BE6500_Web_Layout_Stage6A_READONLY.txt')
        self._job('Проверка layout.css (этап 6А, только чтение)…', operation, done)

    def _export_router_web_layout(self):
        """Stage 6B: one fixed resource with strict checksum and explicit consent."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
                _t(self, 'Подтверждение экспорта layout.css'),
                _t(self, 'Будет скопирован только layout.css (до 512 КиБ) в ZIP на ПК. '
                   'На роутере ничего не изменится. Перед отправкой проверьте архив. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():
            return collect_web_layout(session, verified_web=web)
        def done(bundle):
            dest = filedialog.asksaveasfilename(
                parent=self, title=_t(self, 'Сохранить layout.css на ПК'),
                defaultextension='.zip', filetypes=[('ZIP archive', '*.zip')],
                initialfile='BE6500_Web_Layout_Stage6_READONLY.zip')
            if not dest:
                self._log('Экспорт layout.css отменён; роутер не изменён.')
                return
            try:
                save_web_layout(bundle, dest)
            except (OSError, SafetyError):
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить ZIP с layout.css.'))
                return
            self.status.set('layout.css сохранён на ПК; роутер не изменён')
            self._log('Этап 6Б: проверенный layout.css сохранён на компьютере.')
            messagebox.showinfo(_t(self, 'Готово'),
                _t(self, 'layout.css скопирован на ПК; роутер не изменён.'))
        self._job('Экспорт layout.css (этап 6Б, только чтение)…', operation, done)

    def _inspect_router_web_catalog(self):
        """Stage 8A: metadata of direct public web view templates only."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_public_catalog(session, verified_web=web)
        def done(report):
            self.status.set('Каталог веб-шаблонов проверен; роутер не изменён')
            self._log('Этап 8А: имена, размеры и SHA-256 публичных шаблонов, без копирования.')
            self._show_language_inventory(report,
                title='Этап 8А — каталог веб-шаблонов (только чтение)',
                initialfile='BE6500_Web_Catalog_Stage8A_READONLY.txt')
        self._job('Проверка списка веб-шаблонов (этап 8А, только чтение)…', operation, done)

    def _export_router_web_catalog(self):
        """Stage 8B: explicit consent, bounded source-only PC ZIP export."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
                _t(self, 'Подтверждение экспорта шаблонов'),
                _t(self, 'На ПК будут скопированы только веб-шаблоны .htm из трёх каталогов '
                   '(до 100 файлов / 5 МиБ), без обхода подпапок. В них могут быть '
                   'технические детали прошивки. Перед отправкой архива просмотрите '
                   'его содержимое. На роутере ничего не изменится. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():
            return collect_public_catalog(session, verified_web=web)
        def done(bundle):
            dest = filedialog.asksaveasfilename(
                parent=self, title=_t(self, 'Сохранить шаблоны этапа 8 на ПК'),
                defaultextension='.zip', filetypes=[('ZIP archive', '*.zip')],
                initialfile='BE6500_Web_Templates_Stage8_READONLY.zip')
            if not dest:
                self._log('Экспорт этапа 8 отменён; роутер не изменён.')
                return
            try:
                save_public_catalog(bundle, dest)
            except (OSError, SafetyError):
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить ZIP веб-шаблонов этапа 8.'))
                return
            self.status.set('Веб-шаблоны сохранены на ПК; роутер не изменён')
            self._log('Этап 8Б: исходные веб-шаблоны сохранены только на ПК.')
            messagebox.showinfo(_t(self, 'Готово'),
                _t(self, 'Веб-шаблоны скопированы на ПК; роутер не изменён.'))
        self._job('Экспорт веб-шаблонов (этап 8Б, только чтение)…', operation, done)

    def _inspect_router_xmir_preflight(self):
        """Stage 9A: fixed-file hashes and mount/hook flags, read-only."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_xmir_preflight(session, verified_web=web)
        def done(report):
            self.status.set('Остатки XMiR проверены; ничего не изменено')
            self._log('Этап 9А: проверены хеши известных старых файлов и наличие хуков; без удаления.')
            self._show_language_inventory(report,
                title='Этап 9А — XMiR перед очисткой (только чтение)',
                initialfile='BE6500_XMiR_Preflight_Stage9A_READONLY.txt')
        self._job('Проверка XMiR (этап 9А, только чтение)…', operation, done)

    def _inspect_router_xmir_mountinfo(self):
        """Stage 9B: inspect only exact mountinfo targets and categorical metadata."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_mount_origin(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Источники XMiR-монтирований проверены; ничего не изменено'))
            self._log(_t(self, 'Этап 9Б: прочитаны только классы источников монтирований; без изменений.'))
            self._show_language_inventory(report,
                title='Этап 9Б — происхождение XMiR-монтирований (только чтение)',
                initialfile='BE6500_XMiR_Mountinfo_Stage9B_READONLY.txt')
        self._job(_t(self, 'Проверка монтирований XMiR (этап 9Б, только чтение)…'), operation, done)

    def _inspect_router_xmir_signature(self):
        """Stage 9D: check fixed mirror metadata, without exporting source paths."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_signature(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Схема временных копий XMiR проверена; ничего не изменено'))
            self._log(_t(self, 'Этап 9D: проверены только разрешённые признаки источников; без изменений.'))
            self._show_language_inventory(report,
                title='Этап 9D — схема временных копий XMiR (только чтение)',
                initialfile='BE6500_XMiR_Signature_Stage9D_READONLY.txt')
        self._job(_t(self, 'Проверка схемы XMiR (этап 9D, только чтение)…'), operation, done)

    def _inspect_router_xmir_stock_view(self):
        """Stage 9J: test exposure of a read-only /rom without unmounting."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_stock_view(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Доступность /rom проверена; на роутере изменений нет'))
            self._log(_t(self, 'Этап 9J: только чтение; очистка и откат запрещены.'))
            self._show_language_inventory(report,
                title='Этап 9J — заводской слой /rom (только чтение)',
                initialfile='BE6500_XMiR_Stock_View_Stage9J_READONLY.txt')
        self._job(_t(self, 'Проверка заводского слоя /rom (этап 9J)…'), operation, done)

    def _backup_router_xmir_stage9e(self):
        """Stage 9E: pin/verify 6 language files and save a private ZIP on the PC.

        The user chooses an unused LOCAL path and explicitly confirms prior
        to any SSH read. Even success never unlocks cleanup/rollback.
        """
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
            _t(self, 'Подтверждение резервирования XMiR'),
            _t(self, 'На ПК будут скопированы только 6 известных файлов старой языковой установки, '
                'включая lang_patch.sh. ZIP НЕ ЗАШИФРОВАН: старый скрипт может содержать '
                'чувствительные данные. Храните архив только у себя и не присылайте его. '
                'Это ЧАСТИЧНАЯ копия, не разрешение на очистку; UCI и аварийный откат '
                'пока не сохранены. На роутере ничего не изменится. Продолжить?')):
            return
        path = filedialog.asksaveasfilename(
            parent=self, title=_t(self, 'Сохранить частный архив XMiR на ПК'),
            defaultextension='.zip', filetypes=[('ZIP archive','*.zip')],
            initialfile='BE6500_XMiR_Language_Files_Stage9E_PRIVATE.zip')
        if not path:
            self._log(_t(self, 'Этап 9E: пользователь отменил сохранение; чтение роутера не началось.'))
            return
        # Never allow silent clobber. The backend performs atomic no-overwrite too.
        if Path(path).exists() or Path(path).is_symlink():
            messagebox.showwarning(_t(self, 'Ошибка'),
                _t(self, 'Этап 9E: файл уже существует. Выберите новое имя.'))
            return
        session,web=self.ssh,self.web
        def operation():
            data=collect_verified_backup(session,verified_web=web)
            return save_private_backup(data,path)
        def done(receipt):
            self.status.set(_t(self, 'Шесть файлов XMiR сохранены и проверены на ПК; роутер не изменён'))
            self._log(_t(self, 'Этап 9E: частный ZIP проверен. Удаление и откат по-прежнему запрещены.'))
            self._show_language_inventory(receipt,
                title='Этап 9E — частичная копия файлов XMiR (проверена)',
                initialfile='BE6500_XMiR_Backup_Stage9E_RECEIPT_NO_CONTENTS.txt')
        self._job(_t(self, 'Проверенное копирование 6 языковых файлов XMiR на ПК (этап 9E)…'), operation, done)

    def _inspect_router_xmir_uci(self):
        """Stage 9F — categorical language UCI audit; never export raw UCI values."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_uci(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Структура языковых UCI-параметров проверена; роутер не изменён'))
            self._log(_t(self, 'Этап 9F: только категории UCI, без секретов, записи и резервирования.'))
            self._show_language_inventory(report,
                title='Этап 9F — языковые UCI-параметры (только чтение)',
                initialfile='BE6500_XMiR_UCI_Stage9F_READONLY.txt')
        self._job(_t(self, 'Проверка языковых UCI-параметров XMiR (этап 9F)…'), operation, done)

    def _backup_router_xmir_uci_stage9g(self):
        """Only fixed XMiR language UCI fields, captured in a PRIVATE local ZIP."""
        if (not self.ssh_ready or not self.ssh or not self.web
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'),
                _t(self, 'Для проверки языков нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self, 'Подтверждение'),
            _t(self, 'Этап 9G: сохранить только точные значения выбранных языковых ключей UCI в частный ZIP на ПК? Ничего не менять на роутере. Это НЕ полный откат.')):
            self._log(_t(self, 'Этап 9G: копирование отменено; роутер не опрашивался.'))
            return
        path=filedialog.asksaveasfilename(
            title=_t(self, 'Этап 9G — частный снимок языковых UCI-параметров'),
            defaultextension='.zip', filetypes=[('ZIP', '*.zip')],
            initialfile='BE6500_XMiR_Language_UCI_Stage9G_PRIVATE.zip')
        if not path:
            self._log(_t(self, 'Этап 9G: копирование отменено; роутер не опрашивался.'))
            return
        if Path(path).exists() or Path(path).is_symlink():
            messagebox.showwarning(_t(self, 'Ошибка'),
                _t(self, 'Этап 9G: файл уже существует; выберите новое имя.'))
            return
        session, web=self.ssh,self.web
        def operation():
            data=collect_verified_uci_fields(session,verified_web=web)
            return save_private_uci_backup(data,path)
        def done(receipt):
            self.status.set(_t(self, 'Выбранные языковые параметры UCI сохранены на ПК; роутер не изменён'))
            self._log(_t(self, 'Этап 9G: только выбранные поля. Аварийный откат ещё не готов.'))
            self._show_language_inventory(receipt,
                title='Этап 9G — проверенный частный снимок UCI',
                initialfile='BE6500_XMiR_UCI_Stage9G_RECEIPT_NO_VALUES.txt')
        self._job(_t(self, 'Сохранение выбранных полей UCI (этап 9G)…'), operation, done)

    def _backup_router_xmir_full_uci_stage9l(self):
        """Exact full LuCI/firewall private backup pinned to owner stage 9G."""
        if self.busy or not self.ssh_ready or self.ssh is None or self.web is None or self.current_ip != self.ip.get().strip():
            return
        if not messagebox.askyesno(
            _t(self, 'Внимание: приватные настройки'),
            _t(self, 'Этап 9L скопирует ВСЕ содержимое /etc/config/luci и /etc/config/firewall в НЕЗАШИФРОВАННЫЙ ZIP на вашем ПК. Там могут быть пароли и SSH-настройки. Не пересылайте ZIP! Роутер не изменяется. Продолжить?')):
            self._log(_t(self, 'Этап 9L: отменено до чтения роутера.'))
            return
        reference=filedialog.askopenfilename(
            parent=self, title=_t(self, 'Этап 9L — выбрать свой проверенный ZIP этапа 9G'),
            filetypes=[('ZIP', '*.zip')])
        if not reference:
            self._log(_t(self, 'Этап 9L: отменено до чтения роутера.'))
            return
        dest=filedialog.asksaveasfilename(
            parent=self, title=_t(self, 'Этап 9L — сохранить приватный ZIP с полными конфигурациями'),
            defaultextension='.zip', filetypes=[('ZIP', '*.zip')],
            initialfile='BE6500_XMiR_Full_UCI_Stage9L_PRIVATE_DO_NOT_SHARE.zip')
        if not dest:
            self._log(_t(self, 'Этап 9L: отменено до чтения роутера.'))
            return
        if Path(dest).exists() or Path(dest).is_symlink():
            messagebox.showwarning(_t(self, 'Ошибка'), _t(self, 'Этап 9L: файл уже существует; выберите новое имя.'))
            return
        session, web=self.ssh,self.web
        def operation():
            expected=load_verified_9g_hashes(reference)
            data=collect_verified_full_uci(session, expected, verified_web=web)
            return save_private_full_uci(data,dest)
        def done(receipt):
            self.status.set(_t(self, 'Этап 9L: два файла UCI скопированы на ПК; роутер не изменён'))
            self._log(_t(self, 'Этап 9L: приватный ZIP проверен; очистка и аварийный откат запрещены.'))
            self._show_language_inventory(receipt,
                title='Этап 9L — копия двух конфигураций UCI (только ПК)',
                initialfile='BE6500_XMiR_Stage9L_RECEIPT_NO_CONTENTS.txt')
        self._job(_t(self, 'Этап 9L: проверенное чтение LuCI и firewall только на ПК…'), operation, done)

    def _inspect_xmir_live_9r(self):
        if self.busy or not self.ssh_ready or self.ssh is None or self.web is None or self.current_ip != self.ip.get().strip():
            return
        archive = filedialog.askopenfilename(parent=self, title=_t(self, 'Этап 9R — выбрать приватный ZIP 9L'), filetypes=[('ZIP','*.zip')])
        if not archive:
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_live_reference(session, archive, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Этап 9R: сверка завершена; роутер не изменён'))
            self._show_language_inventory(report, title='Этап 9R — проверка firewall и копии 9L', initialfile='BE6500_XMiR_Stage9R_READONLY.txt')
        self._job(_t(self, 'Этап 9R: сверка действующих файлов только чтением…'), operation, done)

    def _toggle_old_xmir_off(self):
        self._toggle_old_xmir(enable=False)

    def _toggle_old_xmir_on(self):
        self._toggle_old_xmir(enable=True)

    def _toggle_old_xmir(self, *, enable):
        """Owner-confirmed byte patch of old XMiR hook; never touches SSH."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        message = (
            'ВОЗВРАТ: вернуть включение прежнего XMiR одним байтом? '
            'Только если предыдущий шаг отключения уже был выполнен и файлы XMiR не удалены. '
            'При несовпадении конфигураций операция будет запрещена. SSH не изменяется.'
            if enable else
            'ВНИМАНИЕ: это ПЕРВАЯ реальная запись в конфигурацию firewall. '
            'Будет изменён ровно один байт enabled=1 → 0 в старом разделе auto_lang_patch. '
            'Действующий firewall не перезапускается, файлы не удаляются, SSH/root не изменяется. '
            'Перед началом нужен ВАШ приватный ZIP этапа 9L на ПК. '
            'Если после последующей перезагрузки SSH потеряется, автоматического отката нет. '
            'Отключить старый автозапуск XMiR?')
        if not messagebox.askyesno(_t(self, 'Подтверждение изменения XMiR'), _t(self, message)):
            return
        backup = filedialog.askopenfilename(parent=self, title=_t(self, 'Выберите свой ПРИВАТНЫЙ ZIP резервной копии 9L'), filetypes=[('ZIP','*.zip')])
        if not backup:
            return
        session, web = self.ssh, self.web
        def operation():
            return execute_switch(session, backup, enable=enable, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Операция XMiR подтверждена. Сохраните квитанцию.'))
            self._show_language_inventory(report, title='XMiR — ограниченная операция с одним байтом',
                initialfile='BE6500_XMiR_One_Byte_Change_RECEIPT.txt')
        self._job(_t(self, 'Сверка резервной копии и точечное переключение XMiR…'), operation, done)

    def _hold_xmir_staging(self):
        self._xmir_staging_hold(restore=False)

    def _unhold_xmir_staging(self):
        self._xmir_staging_hold(restore=True)

    def _xmir_staging_hold(self, *, restore):
        """Only move three hash-pinned, inactive XMiR files inside their directory."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        msg = ('Вернуть три старых файла XMiR из карантина? Их контрольные суммы, '
               'отключённый языковой автозапуск и SSH будут проверены. Ничего другого не изменится.'
               if restore else
               'Три неиспользуемых файла XMiR (старый скрипт и два языковых каталога) '
               'будут переименованы внутри прежнего каталога, БЕЗ удаления. '
               'Сначала будут проверены сохранённые копии 9L и 9E, отключение XMiR, '
               'отсутствие старых монтирований и сохранность SSH. '
               'Это НЕ полная очистка XMiR и НЕ установка RU/EN. Продолжить?')
        if not messagebox.askyesno(_t(self,'Подтверждение операции XMiR'),_t(self,msg)):
            return
        b9l = filedialog.askopenfilename(parent=self,title=_t(self,'Выберите ваш приватный ZIP 9L (конфигурации)'),filetypes=[('ZIP','*.zip')])
        if not b9l: return
        b9e = filedialog.askopenfilename(parent=self,title=_t(self,'Выберите ваш приватный ZIP 9E (файлы XMiR)'),filetypes=[('ZIP','*.zip')])
        if not b9e: return
        session,web=self.ssh,self.web
        def operation():
            return run_quarantine(session,b9l,b9e,restore=restore,verified_web=web)
        def done(report):
            self.status.set(_t(self,'Операция с тремя старыми файлами XMiR завершена. Сохраните квитанцию.'))
            self._show_language_inventory(report,title='XMiR — карантин 3 известных файлов',
                 initialfile='BE6500_XMiR_Three_Legacy_Files_Receipt.txt')
        self._job(_t(self,'Сверка 9L/9E, проверка SSH и перемещение трёх файлов XMiR…'),operation,done)

    def _backup_ruen_originals(self):
        """One required backup before reversible RU/EN installation (no router writes)."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(
            _t(self,'Приватный архив'),
            _t(self,'RU/EN: проверим три заводских шаблона и два языковых файла, '              'сохраним оригиналы в личный ZIP на компьютере. Роутер НЕ изменяется. '              'ZIP может содержать приватные данные интерфейса; не пересылайте его. Продолжить?')):
            return
        b9l=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9L'),filetypes=[('ZIP','*.zip')])
        if not b9l: return
        b9e=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9E'),filetypes=[('ZIP','*.zip')])
        if not b9e: return
        dest=filedialog.asksaveasfilename(parent=self,title=_t(self,'Сохранить резервную копию исходных файлов RU/EN на ПК'),
               defaultextension='.zip',filetypes=[('ZIP','*.zip')],initialfile='BE6500_RUEN_Originals_9AA_PRIVATE_DO_NOT_SHARE.zip')
        if not dest: return
        if Path(dest).exists() or Path(dest).is_symlink():
            messagebox.showwarning(_t(self,'Ошибка'),_t(self,'Такой файл уже существует; выберите новое имя.'))
            return
        session,web=self.ssh,self.web
        def operation():
            return backup_originals(session,b9l,b9e,dest,verified_web=web)
        def done(report):
            self.status.set(_t(self,'Исходные файлы RU/EN сохранены на ПК, роутер не изменён.'))
            self._show_language_inventory(report,title='RU/EN — резервная копия заводских файлов',
                initialfile='BE6500_RUEN_Baseline_9AA_RECEIPT_NO_CONTENTS.txt')
        self._job(_t(self,'RU/EN: сохранение исходных пяти файлов на компьютер…'),operation,done)

    def _rebase_ruen_originals(self):
        """Entirely offline rebasing on owner's private 9AA ZIP. No SSH usage."""
        if self.busy:
            return
        if not messagebox.askyesno(
                _t(self,'RU/EN — подготовка'),
                _t(self,'Выберите вашу личную резервную копию 9AA. На компьютере будет создан отдельный приватный ZIP с пятью кандидатными файлами на основе текущих оригиналов. Ничего на роутере не изменится. Продолжить?')):
            return
        backup=filedialog.askopenfilename(
            parent=self,title=_t(self,'Выберите ваш приватный ZIP 9AA'),
            filetypes=[('ZIP','*.zip')])
        if not backup:return
        dest=filedialog.asksaveasfilename(
            parent=self,title=_t(self,'Сохранить приватный пакет RU/EN 9AB на ПК'),
            defaultextension='.zip',filetypes=[('ZIP','*.zip')],
            initialfile='BE6500_RUEN_9AB_PRIVATE_PREPARED_NOT_INSTALLER.zip')
        if not dest:return
        if Path(dest).exists() or Path(dest).is_symlink():
            messagebox.showwarning(_t(self,'Ошибка'),_t(self,'Такой файл уже существует; выберите новое имя.'))
            return
        def operation():
            return rebase_private_9aa(backup,dest)
        def done(receipt):
            self.status.set(_t(self,'RU/EN 9AB: офлайн-кандидат сохранён, роутер не изменён.'))
            self._show_language_inventory(receipt,title='RU/EN — офлайн-согласование 9AB',
                  initialfile='BE6500_RUEN_9AB_RECEIPT_NO_CONTENTS.txt')
        self._job(_t(self,'RU/EN: согласование шаблонов с приватной копией на компьютере…'),operation,done)

    def _trial_ruen_9ac(self):
        """Temporary only: volatile LuCI bind mounts, never a permanent install."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            messagebox.showwarning(_t(self,'Доступ'), _t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        msg = ('Это временная проба наших каталогов RU/EN. Для проверки будут созданы '
               'только файлы в RAM (/tmp) и два временных LuCI-монтирования. '
               'Перезагрузка снимает монтирования. ВАЖНО: выбор RU/EN на странице '
               'роутера через его штатный переключатель может ЗАПИСАТЬ язык в '
               'постоянные настройки. Перед отменой пробы обязательно выберите '
               'китайский язык в веб-интерфейсе. При потере доступа не повторяйте '
               'операцию и не делайте сброс настроек. Начать пробу?')
        if not messagebox.askyesno(_t(self,'RU/EN — временная проверка 9AC'), _t(self,msg)):
            return
        b9l=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9L'),filetypes=[('ZIP','*.zip')])
        if not b9l:return
        b9aa=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9AA'),filetypes=[('ZIP','*.zip')])
        if not b9aa:return
        b9ab=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватный пакет 9AB'),filetypes=[('ZIP','*.zip')])
        if not b9ab:return
        session,web=self.ssh,self.web
        def operation():
            return trial_start(session,b9l,b9aa,b9ab,web=web)
        def done(receipt):
            self.status.set(_t(self,'RU/EN: временная подмена включена. Переключение языка на сайте может сохранять UCI.'))
            self._show_language_inventory(receipt,title='RU/EN — временная проверка 9AC',initialfile='BE6500_RUEN_9AC_TEMPORARY_RECEIPT.txt')
        self._job(_t(self,'RU/EN: безопасная подготовка RAM и временное монтирование…'),operation,done)

    def _cancel_ruen_9ac(self):
        """Unmount our exact temporary mirrors only after zh_cn has been restored."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'), _t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self,'RU/EN — отмена 9AC'),
              _t(self,'Сначала в веб-интерфейсе роутера выберите китайский язык и убедитесь, что он включён. '
                  'Только затем Manager снимет два собственных временных монтирования без изменения SSH и firewall. '
                  'Если китайский язык не выбран, операция будет заблокирована. Продолжить?')):
            return
        session,web=self.ssh,self.web
        def operation():return trial_cancel(session,web=web)
        def done(receipt):
            self.status.set(_t(self,'RU/EN: собственные временные монтирования сняты.'))
            self._show_language_inventory(receipt,title='RU/EN — отмена временной пробы 9AC',initialfile='BE6500_RUEN_9AC_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN: проверка zh_cn и точное снятие временных монтирований…'),operation,done)

    def _backup_ruen_screen_9ad(self):
        """Read-only private backup of three screen templates for RU/EN v7."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),_t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self,'RU/EN — три дополнительных шаблона'),
              _t(self,'Сохранить на компьютере три исходных файла экранов без записи на роутер? '
                  'XMiR должен оставаться отключён, а временная RU/EN — снята. Продолжить?')):
            return
        b9l=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9L'),filetypes=[('ZIP','*.zip')])
        if not b9l:return
        b9aa=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9AA'),filetypes=[('ZIP','*.zip')])
        if not b9aa:return
        dest=filedialog.asksaveasfilename(parent=self,title=_t(self,'Сохраните приватную копию 9AD'),
                defaultextension='.zip',initialfile='BE6500_RUEN_9AD_PRIVATE_SCREEN_ORIGINALS.zip',filetypes=[('ZIP','*.zip')])
        if not dest:return
        session,web=self.ssh,self.web
        def operation():return backup_screen_templates(session,b9l,b9aa,dest,verified_web=web)
        def done(receipt):
            self.status.set(_t(self,'RU/EN: три дополнительных шаблона сохранены на ПК.'))
            self._show_language_inventory(receipt,title='RU/EN 9AD — исходные экраны',initialfile='BE6500_RUEN_9AD_READONLY_RECEIPT.txt')
        self._job(_t(self,'RU/EN: чтение трёх шаблонов на ПК (9AD)…'),operation,done)

    def _rebase_ruen_screens_9ae(self):
        """Offline-only, never uses a router connection or changes files on router."""
        if self.busy:
            return
        if not messagebox.askyesno(_t(self,'RU/EN v7 — офлайн-подготовка'),
              _t(self,'Сопоставить сохранённые экраны из 9AD с исправлениями RU/EN v7? '
                  'Будет создан только новый приватный архив на ПК. Установка на роутер НЕ выполняется. Продолжить?')):
            return
        b9aa=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию 9AA'),filetypes=[('ZIP','*.zip')])
        if not b9aa:return
        b9ab=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватный пакет 9AB'),filetypes=[('ZIP','*.zip')])
        if not b9ab:return
        b9ad=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите приватную копию экранов 9AD'),filetypes=[('ZIP','*.zip')])
        if not b9ad:return
        dest=filedialog.asksaveasfilename(parent=self,title=_t(self,'Сохраните приватный пакет RU/EN 9AE'),
                    defaultextension='.zip',initialfile='BE6500_RUEN_9AE_PRIVATE_V7_NOT_INSTALLER.zip',filetypes=[('ZIP','*.zip')])
        if not dest:return
        def operation():return rebase_9ad(b9aa,b9ab,b9ad,dest)
        def done(receipt):
            self.status.set(_t(self,'RU/EN v7: офлайн-пакет подготовлен; роутер не изменён.'))
            self._show_language_inventory(receipt,title='RU/EN v7 — согласование с 9AD',
                      initialfile='BE6500_RUEN_9AE_OFFLINE_RECEIPT.txt')
        self._job(_t(self,'RU/EN v7: проверка приватных файлов на ПК (9AE)…'),operation,done)

    def _toggle_web_password_visibility(self):
        self.web_password_entry.configure(show='' if self.show_web_password.get() else '•')

    def _clear_login_on_ip_change(self,*_):
        current=self.ip.get().strip()
        if current==self._login_ip:return
        self._login_ip=current
        self.web_password.set('');self.sn.set('');self.root_custom.set('')
        self.show_web_password.set(False);self._toggle_web_password_visibility()

    def _choose_ruen_project(self):
        if self.busy:return
        p=filedialog.askopenfilename(parent=self,title=_t(self,'Выберите единый приватный ZIP RU/EN'),filetypes=[('ZIP','*.zip')])
        if not p:return
        def done(_):
            self.project_path=p  # session only; never remember private paths
            messagebox.showinfo('RU/EN',_t(self,'Единый архив проверен и выбран.'))
        self._job(_t(self,'RU/EN: проверка единого ZIP на ПК…'),lambda:ruen_project.read_project(p) is not None,done)

    def _forget_ruen_project(self):
        if self.busy:return
        self.project_path=''  # session only

    def _project_operation(self, keys, callback):
        path=self.project_path
        if not path:raise SafetyError('RU/EN: сначала создайте или выберите единый ZIP проекта.')
        with ruen_project.project_paths(path,keys) as paths:
            return callback(*paths)

    def _v8_project_path(self):
        path=getattr(self,'project_path','')
        if path:return path
        messagebox.showwarning('RU/EN',_t(self,'Сначала создайте или выберите единый ZIP RU/EN.'))
        return None

    def _v8_access(self):
        if self.busy:return False
        if (not self.ssh_ready or self.ssh is None or self.web is None or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False) or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),_t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return False
        return True

    def _verify_ruen_v8(self):
        if self.busy:return
        path=self._v8_project_path()
        if not path:return
        def done(report):
            self.status.set(_t(self,'RU/EN v8: локальная проверка пройдена; роутер не изменён.'))
            self._show_language_inventory(report,title='RU/EN v8 — офлайн',initialfile='BE6500_RUEN_V8_OFFLINE_RECEIPT.txt')
        self._job(_t(self,'RU/EN v8: проверка единого ZIP и точных шаблонов на ПК…'),lambda:ruen_v8_rebase.verify_project(path),done)

    def _start_ruen_v8(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v8',_t(self,'Проверка v8 офлайн пройдена? В интерфейсе выбран китайский язык, проба v7 штатно снята? '
               'Будут повторно проверены все пять архивов и оригиналы, затем подключены только RAM-файлы. '
               'Не перезагружать роутер. При ошибке не повторять, проверить состояние v8. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v8: временная проба включена.'))
            self._show_language_inventory(report,title='RU/EN v8 — проба',initialfile='BE6500_RUEN_V8_TRIAL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v8: проверка и временные RAM-монтирования…'),lambda:ruen_v8_trial.trial_start(session,path,web=web),done)

    def _cancel_ruen_v8(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v8',_t(self,'Выбран китайский язык (简体中文)? Будут сняты только проверенные собственные монтирования v8. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v8: временные монтирования сняты.'))
            self._show_language_inventory(report,title='RU/EN v8 — снятие',initialfile='BE6500_RUEN_V8_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v8: штатное снятие временной пробы…'),lambda:ruen_v8_trial.trial_cancel(session,web=web),done)

    def _state_ruen_v8(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v8: состояние проверено только чтением.'))
            self._show_language_inventory(report,title='RU/EN v8 — состояние',initialfile='BE6500_RUEN_V8_STATE_READONLY.txt')
        self._job(_t(self,'RU/EN v8: проверка состояния только чтением…'),lambda:ruen_v8_state_probe.inspect(session),done)

    def _verify_ruen_v9(self):
        if self.busy:return
        path=self._v8_project_path()
        if not path:return
        def done(report):
            self.status.set(_t(self,'RU/EN v9: локальная проверка пройдена; роутер не изменён.'))
            self._show_language_inventory(report,title='RU/EN v9 — офлайн',initialfile='BE6500_RUEN_V9_OFFLINE_RECEIPT.txt')
        self._job(_t(self,'RU/EN v9: проверка единого ZIP и точных шаблонов на ПК…'),lambda:ruen_v9_rebase.verify_project(path),done)

    def _start_ruen_v9(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v9',_t(self,'Проверка v9 офлайн пройдена? В интерфейсе выбран китайский язык, проба v8 штатно снята? '
               'Будут повторно проверены все пять архивов и оригиналы, затем подключены только RAM-файлы. '
               'Не перезагружать роутер. При ошибке не повторять, проверить состояние v9. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v9: временная проба включена.'))
            self._show_language_inventory(report,title='RU/EN v9 — проба',initialfile='BE6500_RUEN_V9_TRIAL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v9: проверка и временные RAM-монтирования…'),lambda:ruen_v9_trial.trial_start(session,path,web=web),done)

    def _cancel_ruen_v9(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v9',_t(self,'Выбран китайский язык (简体中文)? Будут сняты только проверенные собственные монтирования v9. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v9: временные монтирования сняты.'))
            self._show_language_inventory(report,title='RU/EN v9 — снятие',initialfile='BE6500_RUEN_V9_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v9: штатное снятие временной пробы…'),lambda:ruen_v9_trial.trial_cancel(session,web=web),done)

    def _state_ruen_v9(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v9: состояние проверено только чтением.'))
            self._show_language_inventory(report,title='RU/EN v9 — состояние',initialfile='BE6500_RUEN_V9_STATE_READONLY.txt')
        self._job(_t(self,'RU/EN v9: проверка состояния только чтением…'),lambda:ruen_v9_state_probe.inspect(session),done)

    def _verify_ruen_v10(self):
        if self.busy:return
        path=self._v8_project_path()
        if not path:return
        def done(report):
            self.status.set(_t(self,'RU/EN v10: локальная проверка пройдена; роутер не изменён.'))
            self._show_language_inventory(report,title='RU/EN v10 — офлайн',initialfile='BE6500_RUEN_V10_OFFLINE_RECEIPT.txt')
        self._job(_t(self,'RU/EN v10: проверка единого ZIP и точных шаблонов на ПК…'),lambda:ruen_v10_rebase.verify_project(path),done)

    def _start_ruen_v10(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v10',_t(self,'Проверка v10 офлайн пройдена? В интерфейсе выбран китайский язык, проба v9 штатно снята? '
               'Будут повторно проверены все пять архивов и оригиналы, затем подключены только RAM-файлы. '
               'Не перезагружать роутер. При ошибке не повторять, проверить состояние v10. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v10: временная проба включена.'))
            self._show_language_inventory(report,title='RU/EN v10 — проба',initialfile='BE6500_RUEN_V10_TRIAL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v10: проверка и временные RAM-монтирования…'),lambda:ruen_v10_trial.trial_start(session,path,web=web),done)

    def _cancel_ruen_v10(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v10',_t(self,'Выбран китайский язык (简体中文)? Будут сняты только проверенные собственные монтирования v10. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v10: временные монтирования сняты.'))
            self._show_language_inventory(report,title='RU/EN v10 — снятие',initialfile='BE6500_RUEN_V10_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v10: штатное снятие временной пробы…'),lambda:ruen_v10_trial.trial_cancel(session,web=web),done)

    def _state_ruen_v10(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v10: состояние проверено только чтением.'))
            self._show_language_inventory(report,title='RU/EN v10 — состояние',initialfile='BE6500_RUEN_V10_STATE_READONLY.txt')
        self._job(_t(self,'RU/EN v10: проверка состояния только чтением…'),lambda:ruen_v10_state_probe.inspect(session),done)

    def _verify_ruen_v11(self):
        # Only reads the owner's verified local project ZIP. No SSH session.
        if self.busy:return
        path=self._v8_project_path()
        if not path:return
        def done(report):
            self.status.set(_t(self,'RU/EN v11: офлайн-проверка пройдена, роутер не изменён.'))
            self._show_language_inventory(report,title='RU/EN v11 — офлайн',initialfile='BE6500_RUEN_V11_F5_OFFLINE_RECEIPT.txt')
        self._job(_t(self,'RU/EN v11: проверка пяти архивов и переводов на ПК…'),
                  lambda:ruen_v11_rebase.verify_project(path),done)

    def _live_ruen_v11(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v11 F6: исходный Dual WAN проверен только чтением.'))
            self._show_language_inventory(report,title='RU/EN v11 — Dual WAN',initialfile='BE6500_RUEN_V11_DUALWAN_READONLY.txt')
        self._job(_t(self,'RU/EN v11 F6: чтение только статуса исходного шаблона…'),
                  lambda:ruen_v11_live_probe.inspect(session),done)

    def _start_ruen_v11(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v11',_t(self,
                'Офлайн-проверка v11 пройдена? В веб-интерфейсе выбран китайский язык, '
                'а временная v10 штатно снята? Будут проверены пять архивов, '
                'включая исходный Dual WAN, и подключены только RAM-файлы. '
                'При отказе не повторять, проверить состояние v11. '
                'Не перезагружать роутер. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v11: временная проба включена.'))
            self._show_language_inventory(report,title='RU/EN v11 — проба',initialfile='BE6500_RUEN_V11_TRIAL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v11: проверка источников и RAM-монтирования…'),
                  lambda:ruen_v11_trial.trial_start(session,path,web=web),done)

    def _cancel_ruen_v11(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v11',_t(self,
                'Выбран китайский язык (简体中文)? Будут сняты только подтверждённые '
                'собственные RAM-монтирования v11. Продолжить?')):return
        session,web=self.ssh,self.web
        def done(report):
            self.status.set(_t(self,'RU/EN v11: временная проба снята.'))
            self._show_language_inventory(report,title='RU/EN v11 — снятие',initialfile='BE6500_RUEN_V11_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v11: штатное снятие RAM-монтирований…'),
                  lambda:ruen_v11_trial.trial_cancel(session,web=web),done)

    def _state_ruen_v11(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v11: состояние проверено только чтением.'))
            self._show_language_inventory(report,title='RU/EN v11 — состояние',initialfile='BE6500_RUEN_V11_STATE_READONLY.txt')
        self._job(_t(self,'RU/EN v11: проверка RAM-монтирований только чтением…'),
                  lambda:ruen_v11_state_probe.inspect(session),done)

    def _clean_ruen_v11_ram(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v11 FIX2',_t(self,
                'Остались только наши несмонтированные файлы v11 в оперативной памяти? '
                'Будут повторно проверены язык, исходный Dual WAN, структура папки '
                'и отсутствие всех монтирований. Затем будет удалена ТОЛЬКО папка '
                '/tmp/be65v11. Заводские файлы, настройки и SSH не меняются. '
                'Автоматического включения v11 не будет. Продолжить?')):return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v11: собственный остаток RAM очищен и проверен.'))
            self._show_language_inventory(report,title='RU/EN v11 — очистка RAM',initialfile='BE6500_RUEN_V11_RAM_CLEAN_FIX2_RECEIPT.txt')
        self._job(_t(self,'RU/EN v11: защищённая очистка только собственной RAM-папки…'),
                  lambda:ruen_v11_ram_cleanup.cleanup(session),done)

    def _check_ruen_boot_facts(self):
        # Strictly diagnostic; this cannot arm or install a persistent hook.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN F2: условия проверены только чтением; запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN — условия постоянной установки',initialfile='BE6500_RUEN_F2_BOOT_FACTS_READONLY.txt')
        self._job(_t(self,'RU/EN F2: проверка условий автозапуска только чтением…'),
                  lambda:ruen_persistent_readiness.inspect(session),done)

    def _check_ruen_detail_f3(self):
        # Exact read-only diagnostics. Never starts or authorizes persistence.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN F3: уточнение выполнено; запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN — место и автозапуск',initialfile='BE6500_RUEN_F3_DETAIL_READONLY.txt')
        self._job(_t(self,'RU/EN F3: уточнение условий только чтением…'),
                  lambda:ruen_persistent_detail_f3.inspect(session),done)

    def _check_ruen_budget_f4(self):
        # Verifies owner project OFFLINE, then reads bounded facts from a
        # confirmed session. No installer, UCI writes, hook or mount actions.
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN F4: расчёт выполнен; постоянная запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN — объём и запуск',initialfile='BE6500_RUEN_F4_READONLY.txt')
        self._job(_t(self,'RU/EN F4: проверка единого ZIP и условий автозапуска без изменений…'),
                  lambda:ruen_permanent_budget_f4.inspect(session,path),done)

    def _check_ruen_review_f7(self):
        # The currently running v11 is read-only inspected, never unmounted.
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN F7: место и загрузка проверены; постоянная запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — постоянная установка',initialfile='BE6500_RUEN_F7_V11_READONLY.txt')
        self._job(_t(self,'RU/EN F7: проверка v11 и загрузки без изменений…'),
                  lambda:ruen_v11_persistent_review_f7.inspect(session,path),done)

    def _ruen_boot_f9(self):
        # Live router: constant read-only commands, no UCI write or mount changes.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self, 'F9: зависимости загрузки прочитаны; постоянная запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F9, только чтение',initialfile='BE6500_RUEN_V11_F9_READONLY.txt')
        self._job(_t(self, 'F9: чтение статических условий загрузки без изменений…'),
                  lambda:ruen_v11_boot_evidence_f9.inspect(session),done)

    def _ruen_service_f10(self):
        # F9 must pass again before collecting a new bounded live snapshot.
        # No rootfs edits, RAM changes, firewall calls or installation.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self, 'F10: отдельный сервис проверен; запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F10, только чтение',initialfile='BE6500_RUEN_V11_F10_SERVICE_READONLY.txt')
        self._job(_t(self, 'F10: анализ отдельной службы без изменения роутера…'),
                  lambda:ruen_v11_service_topology_f10.inspect(session),done)

    def _ruen_backing_f11(self):
        # Re-check F10 (which re-checks F9) and classify mountpoints only.
        # No write tests, no service execution, no boot registration.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self, 'F11: источники /etc проверены; постоянная запись запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F11, только чтение',initialfile='BE6500_RUEN_V11_F11_BACKING_READONLY.txt')
        self._job(_t(self, 'F11: проверка источников /etc и rc.d только чтением…'),
                  lambda:ruen_v11_boot_backing_f11.inspect(session),done)

    def _ruen_etc_f12(self):
        # Requires and rechecks F11 → F10 → F9, then refines `other` types.
        # Zero writes, mounts, service calls, reboots or locale changes.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self, 'F12: фактический тип /etc уточнён; установка запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F12, только чтение',initialfile='BE6500_RUEN_V11_F12_ETC_BACKING_READONLY.txt')
        self._job(_t(self, 'F12: уточнение типов /etc и rc.d только чтением…'),
                  lambda:ruen_v11_etc_backing_f12.inspect(session),done)

    def _ruen_cron_f13(self):
        # Recheck F12/F11/F10/F9 then inspect stock cron only read-only.
        # Cron is at most a deferred start candidate, never early boot recovery.
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self, 'F13: cron проверен; установка запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F13, только чтение',initialfile='BE6500_RUEN_V11_F13_CRON_READONLY.txt')
        self._job(_t(self, 'F13: проверка cron без изменения расписаний…'),
                  lambda:ruen_v11_cron_candidate_f13.inspect(session),done)

    def _status_ruen_persistent(self):
        if not self._v8_access():return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'Постоянная RU/EN: состояние проверено без изменений.'))
            self._show_language_inventory(report,title='RU/EN v11 — постоянная, статус',
                 initialfile='BE6500_RUEN_V11_PERSISTENT_STATUS.txt')
        self._job(_t(self,'RU/EN v11: проверка установленной версии…'),
                  lambda:ruen_v11_persistent_f18.inspect(session),done)

    def _toggle_recovery_visibility(self):
        # Purely local widget state; no disk/network I/O.
        self.recovery_new_entry.configure(show='' if self.show_recovery_new.get() else '•')
        self.recovery_confirm_entry.configure(show='' if self.show_recovery_confirm.get() else '•')

    def _inspect_nand_compact(self):
        if not self.ssh_ready or not self.ssh or not self.web:
            messagebox.showwarning(_t(self,'Доступ'),_t(self,'Сначала проверьте root по SSH.'),parent=self)
            return
        if self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self,'Адрес'),_t(self,'IP изменён: повторите проверку.'),parent=self)
            return
        sess, web = self.ssh, self.web
        def operation():
            web.recheck()
            plan = inspect_backup(sess)  # /proc/mtd metadata only
            topo = inspect_topology(sess, plan.layout_fingerprint)  # sysfs metadata
            report = inspect_flash_health(sess, topo)  # ECC/UBI counters
            return plan, topo, report
        def done(results):
            self.backup_plan, self.topology, report = results
            self.status.set('Диагностика NAND/UBI выполнена (только чтение)')
            self._log('NAND/UBI: '+report.assessment()[1])
            self._log('Проверены доступные метаданные разделов и счётчики ECC/UBI. Настройки и данные роутера не изменялись.')
            self._show_flash_health(report)
        self._job(_t(self,'Быстрая диагностика NAND/UBI — только чтение…'),operation,done)

    def _install_locale(self):
        if not self._v8_access(): return
        sess=self.ssh
        def preflight():
            self.web.recheck()
            return xmir_safe_cleanup_v78.inspect(sess,verified_web=self.web)
        def checked(report):
            if report.state in ('ACTIVE','UNKNOWN'):
                message=('НАЙДЕНЫ КОНФЛИКТУЮЩИЕ СЛЕДЫ XMiR PATCHER.\n\n'
                         'Перед установкой откройте:\n'
                         '«Дополнительно» → «Удалить остатки XMiR Patcher».\n\n'
                         'Если патчер всё ещё активен или его файлы неизвестны, '
                         'очистка остановится без изменений для защиты SSH/root.')
                self.status.set(_t(self,message))
                messagebox.showwarning(_t(self,'Конфликт XMiR'),_t(self,message),parent=self)
                return
            self._continue_install_locale()
        self._job(_t(self,'Проверка известных конфликтов XMiR (только чтение)…'),preflight,checked)

    def _continue_install_locale(self):
        """Install the approved F19 RU/EN v11 bundle compiled into Manager.

        The user never needs to find, download or import a private ZIP.
        All integrity checks run BEFORE any router write.
        """
        if not messagebox.askyesno(_t(self,'Установка RU/EN'),_t(self,
                'В Manager встроена проверенная RU/EN v11. Будут установлены только '
                'наши файлы в /data и одна строка cron. На чистой прошивке '
                'при необходимости добавятся только отсутствующие записи RU/EN в настройках LuCI. '
                'Перед установкой программа проверит модель, прошивку, состояние языков, исходные шаблоны и '
                'целостность комплекта F19. SSH/root, firewall и заводские файлы LuCI '
                'не меняются. При удалении добавленные записи будут убраны. '
                'Если конфигурация отличается, установка безопасно остановится. '
                'Продолжить?'),parent=self):return
        sess=self.ssh
        def done(receipt):
            self.status.set('RU/EN v11: установка завершена; результат в квитанции')
            self._show_language_inventory(receipt,title='RU/EN v11 — встроенная установка',
                                         initialfile='BE6500_RUEN_V11_EMBEDDED_INSTALL_RESULT.txt')
        self._job(_t(self,'Установка встроенной RU/EN v11 с F19 автозапуском…'),
                  lambda:embedded_ruen_v11.install(sess),done)

    def _delete_locale(self):
        if not self._v8_access():return
        sess=self.ssh
        def preliminary():
            self.web.recheck()
            return ruen_v11_clean_release.plan_removal(sess)
        def checked(stage):
            if stage=='ABSENT':
                self.delete_notice_text.set(_t(self,'ЛОКАЛИЗАЦИЯ УЖЕ УДАЛЕНА'))
                self.status.set(_t(self,'Локализация не установлена; ничего не изменено.'))
                self._log('RU/EN: отсутствует; удаление не требуется.')
                return
            if stage=='REBOOT_PENDING':
                self.delete_notice_text.set(_t(self,'УДАЛЕНИЕ ПОДГОТОВЛЕНО\nПЕРЕЗАГРУЗИТЕ РОУТЕР'))
                self.status.set(_t(self,'Постоянные компоненты RU/EN удалены; ожидается штатная перезагрузка.'))
                return
            warning=('Проверки пройдены. Будут отключены только собственный автозапуск RU/EN '
                     'и принадлежащие Manager файлы в /data. RAM-монтирования будут сняты '
                     'штатной перезагрузкой. SSH/root, firewall и заводские файлы не изменяются. '
                     'Удалить локализацию?')
            if not messagebox.askyesno(_t(self,'Подтвердите удаление RU/EN'),_t(self,warning),parent=self):return
            def done(receipt):
                if receipt.state=='REBOOT_REQUIRED':
                    self.delete_notice_text.set(_t(self,'УДАЛЕНИЕ ПОДГОТОВЛЕНО\nПЕРЕЗАГРУЗИТЕ РОУТЕР'))
                    self.status.set(_t(self,'Автозапуск и файлы RU/EN удалены. Для возврата заводского вида перезагрузите роутер.'))
                else:
                    self.delete_notice_text.set(_t(self,'ЛОКАЛИЗАЦИЯ УДАЛЕНА'))
                    self.status.set(_t(self,'Удаление локализации проверено; перезагрузка не требуется.'))
                if not self.delete_notice.winfo_manager():
                    self.delete_notice.pack(before=self.log_heading,fill='x',pady=(10,6))
                self._show_language_inventory(receipt,title='RU/EN v11 — удаление',
                                              initialfile='BE6500_RUEN_V11_REMOVE_RESULT.txt')
            self._job(_t(self,'Безопасное удаление собственной RU/EN…'),
                      lambda:ruen_v11_clean_release.uninstall(sess),done)
        self.delete_notice_text.set(_t(self,'ПРОВЕРКА ПЕРЕД УДАЛЕНИЕМ RU/EN…'))
        if not self.delete_notice.winfo_manager():
            self.delete_notice.pack(before=self.log_heading,fill='x',pady=(10,6))
        self._job(_t(self,'Проверка языка, файлов, cron и RAM (без изменений)…'), preliminary, checked)

    def _cleanup_xmir_v78(self):
        if not self._v8_access():return
        sess,web=self.ssh,self.web
        def operation():
            web.recheck()
            return xmir_safe_cleanup_v78.inspect(sess,verified_web=web)
        def done(report):
            if report.state=='ABSENT':
                self.status.set(_t(self,'Известные остатки XMiR Patcher не обнаружены.'))
                self._log('XMiR: известные остатки не обнаружены, ничего не менялось.')
                return
            if report.state=='DORMANT':
                self.status.set(_t(self,'Остатки XMiR неактивны. Достоверно определить их владельца нельзя; файлы оставлены без изменений.'))
                self._log('XMiR: старые неактивные файлы без автозапуска; очистка не требуется для RU/EN.')
                return
            if report.state=='ACTIVE':
                self.status.set(_t(self,'Найден активный XMiR. Автоматическое удаление заблокировано для защиты SSH/root.'))
                self._log('XMiR: активный автозапуск/монтирование. Безопасное удаление требует отдельной подготовки.')
                return
            if report.state=='UNKNOWN':
                self.status.set(_t(self,'Найдены неизвестные следы XMiR: удаление остановлено.'))
                return
            if not messagebox.askyesno(_t(self,'Остатки XMiR Patcher'),
                    _t(self,'Сначала переключите веб-интерфейс на Chinese (Simplified) / 中文. Найдены известные НЕАКТИВНЫЕ файлы XMiR. Проверить их хеши и переместить '
                     'только эти файлы во временный обратимый карантин? В RAM-backed /etc файлы могут появиться вновь после перезагрузки. SSH, firewall и прошивка не изменяются.'),parent=self):return
            def finished(receipt):
                self.status.set(_t(self,'Известные файлы XMiR временно помещены в карантин; после перезагрузки они могут вернуться.'))
                self._show_language_inventory(receipt,title='XMiR — обратимая очистка',
                                              initialfile='BE6500_XMIR_SAFE_CLEAN_RESULT.txt')
            self._job(_t(self,'Проверка хешей и перемещение известных файлов XMiR…'),
                      lambda:xmir_safe_cleanup_v78.quarantine(sess,verified_web=web),finished)
        self._job(_t(self,'Проверка известных следов XMiR (только чтение)…'),operation,done)

    def _install_ruen_persistent(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v11 — постоянная установка',_t(self,
                'Будут записаны ТОЛЬКО файлы RU/EN в /data и добавлена одна строка '
                'в существующее расписание cron root (с сохранением его копии). '
                'Заводская прошивка 1.0.64, SSH/root, firewall и LuCI НЕ изменяются. '
                'Автозапуск после перезагрузки ещё не испытан. '
                'Если выполнение прервётся, НЕ нажимайте установку снова — пришлите сообщение. '
                'Установить постоянную RU/EN v11?')):return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'RU/EN v11: отложенный автозапуск установлен. Перезагрузка не выполнялась.'))
            self._show_language_inventory(report,title='RU/EN v11 — установка cron',
                initialfile='BE6500_RUEN_V11_PERSISTENT_INSTALL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v11: защищённая запись файлов /data и строки cron…'),
                  lambda:ruen_v11_persistent_f18.install(session,path),done)

    def _repair_ruen_persistent(self):
        if not self._v8_access():return
        path=self._v8_project_path()
        if not path:return
        if not messagebox.askyesno('RU/EN v11 — исправление после перезагрузки',_t(self,
                'F19 исправит ТОЛЬКО наш /data/.../start.sh: сохранит оригинал и уберёт ошибочное '
                'сравнение всего изменяемого файла настроек LuCI с прежним SHA. '
                'Все проверки заводских шаблонов и существующее задание cron останутся. '
                'Затем программа попробует подключить RU/EN в RAM без перезагрузки. '
                'Если возникнет отказ, НЕ нажимайте исправление повторно. Продолжить?')):return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'F19: исправление проверено. См. квитанцию и интерфейс.'))
            self._show_language_inventory(report,title='RU/EN v11 — исправление автозапуска F19',
                initialfile='BE6500_RUEN_V11_F19_REPAIR_RESULT.txt')
        self._job(_t(self,'F19: защищённое исправление и пробный запуск RU/EN без перезагрузки…'),
                  lambda:ruen_v11_boot_repair_f19.repair_and_start(session,path),done)

    def _disable_ruen_persistent(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v11 — отключение',_t(self,
                'Отключить будущие автоматические подключения RU/EN? '
                'Текущие пять RAM-монтирований НЕ снимаются. '
                'Для немедленного возврата китайского языка выберите zh_cn '
                'и используйте существующую кнопку снятия временной v11. Продолжить?')):return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'Автозапуск RU/EN отключён; действующий RAM-интерфейс не изменён.'))
            self._show_language_inventory(report,title='RU/EN v11 — автозапуск отключён',
                initialfile='BE6500_RUEN_V11_AUTOSTART_DISABLED.txt')
        self._job(_t(self,'RU/EN: отключение собственного маркера автозапуска…'),
                  lambda:ruen_v11_persistent_f18.disable(session),done)

    def _enable_ruen_persistent(self):
        if not self._v8_access():return
        if not messagebox.askyesno('RU/EN v11 — включение',_t(self,
                'Вновь разрешить уже установленному cron подключать RU/EN? '
                'Прошивка и заводские файлы не меняются. Продолжить?')):return
        session=self.ssh
        def done(report):
            self.status.set(_t(self,'Автозапуск RU/EN вновь разрешён.'))
            self._show_language_inventory(report,title='RU/EN v11 — автозапуск включён',
                initialfile='BE6500_RUEN_V11_AUTOSTART_ENABLED.txt')
        self._job(_t(self,'RU/EN: включение собственного маркера автозапуска…'),
                  lambda:ruen_v11_persistent_f18.enable(session),done)

    def _ruen_recovery_f14(self):
        # PC-only: owner selects an F13 receipt. No network connection,
        # private project ZIP, or on-device file is accessed.
        if self.busy:
            return
        selected = filedialog.askopenfilename(
            parent=self, title=_t(self, 'F14: выберите квитанцию F13 (только на ПК)'),
            filetypes=[('Text', '*.txt')])
        if not selected:
            return
        def done(report):
            self.status.set(_t(self, 'F14: офлайн-аудит завершён; установка запрещена.'))
            self._show_language_inventory(
                report, title='RU/EN v11 — F14, независимый откат (офлайн)',
                initialfile='BE6500_RUEN_V11_F14_RECOVERY_GATE_OFFLINE.txt')
        self._job(_t(self, 'F14: сверка квитанции и сценариев сбоев на компьютере…'),
                  lambda: ruen_v11_recovery_gate_f14.inspect_receipt(selected), done)

    def _ruen_recovery_f15(self):
        # PC-only plan. Select a local F14 categorical receipt; no SSH or web.
        if self.busy:
            return
        selected = filedialog.askopenfilename(
            parent=self, title=_t(self, 'F15: выберите локальную квитанцию F14'),
            filetypes=[('Text', '*.txt')])
        if not selected:
            return
        def done(report):
            self.status.set(_t(self, 'F15: план восстановления проверен офлайн; установка запрещена.'))
            self._show_language_inventory(
                report, title='RU/EN v11 — F15, внешнее восстановление (офлайн)',
                initialfile='BE6500_RUEN_V11_F15_RECOVERY_PATHS_OFFLINE.txt')
        self._job(_t(self, 'F15: проверка независимых путей восстановления на ПК…'),
                  lambda: ruen_v11_recovery_paths_f15.inspect_receipt(selected), done)

    def _ruen_docs_f16(self):
        # OFFLINE ONLY; read one owner-selected F15 report from PC, no device I/O.
        if self.busy:
            return
        selected = filedialog.askopenfilename(
            parent=self, title=_t(self, 'F16: выберите локальную квитанцию F15'),
            filetypes=[('Text', '*.txt')])
        if not selected:
            return
        def done(report):
            self.status.set(_t(self, 'F16: документация сверена офлайн; установка запрещена.'))
            self._show_language_inventory(
                report, title='RU/EN v11 — F16, документация восстановления RN02 (офлайн)',
                initialfile='BE6500_RUEN_V11_F16_OEM_RECOVERY_DOCS_OFFLINE.txt')
        self._job(_t(self, 'F16: проверка источников восстановления без роутера…'),
                  lambda: ruen_v11_oem_recovery_docs_f16.inspect_receipt(selected), done)

    def _ruen_evidence_f17(self):
        # PC ONLY: exact F16 categorical receipt + optional local stock .bin hash.
        # No router, no firmware download, no flashing, no tool execution.
        if self.busy:
            return
        selected = filedialog.askopenfilename(
            parent=self, title=_t(self, 'F17: выберите локальную квитанцию F16'),
            filetypes=[('Text', '*.txt')])
        if not selected:
            return
        local_bin = filedialog.askopenfilename(
            parent=self, title=_t(self, 'F17: файл RN02 1.0.64 (.bin), если есть; Отмена — пропустить'),
            filetypes=[('Firmware BIN', '*.bin')])
        def done(report):
            self.status.set(_t(self, 'F17: проверка источников и локальных файлов завершена; установка запрещена.'))
            self._show_language_inventory(
                report, title='RU/EN v11 — F17, источники и локальная прошивка (офлайн)',
                initialfile='BE6500_RUEN_V11_F17_LOCAL_RECOVERY_EVIDENCE_OFFLINE.txt')
        self._job(_t(self, 'F17: независимая проверка без роутера…'),
                  lambda: ruen_v11_local_evidence_f17.inspect_receipt(selected,local_bin or None), done)

    def _ruen_boot_lab_f8(self):
        # Pure in-memory simulation; no SSH, web, project ZIP, or router paths.
        if self.busy:return
        def done(report):
            self.status.set(_t(self, 'F8: офлайн-моделирование завершено. Установка запрещена.'))
            self._show_language_inventory(report,title='RU/EN v11 — F8, офлайн',initialfile='BE6500_RUEN_V11_F8_SYNTHETIC_LAB.txt')
        self._job(_t(self, 'F8: искусственные сценарии загрузки и отката на ПК…'),
                  ruen_v11_boot_lab_f8.run,done)

    def _trial_ruen_v7_9af(self):
        """9AF: RAM-only trial of verified private 9AE payload."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),_t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self,'RU/EN v7 — временная проверка 9AF'),
              _t(self,'Временно включить исправленную RU/EN v7? Будут использованы '
                  'только RAM-файлы и четыре временных bind-монтирования. '
                  'Действующие файлы проверяются по резервным копиям. '
                  'Никакого автозапуска и изменений SSH/firewall не будет. '
                  'ВАЖНО: переключение языка на сайте роутера МОЖЕТ сохранить '
                  'выбор в настройках. До отмены выберите китайский. '
                  'Не перезагружайте роутер во время проверки. Продолжить?')):
            return
        if not getattr(self,'project_path',''):
            paths=[]
            for text in ('Выберите приватную копию 9L', 'Выберите приватную копию 9AA',
                         'Выберите приватный пакет 9AB', 'Выберите приватную копию экранов 9AD',
                         'Выберите приватный пакет RU/EN v7 9AE'):
                p=filedialog.askopenfilename(parent=self,title=_t(self,text),filetypes=[('ZIP','*.zip')])
                if not p:return
                paths.append(p)
        else:
            paths=[]
        session,web=self.ssh,self.web
        def operation():
            if paths:return trial_v7_start(session,*paths,web=web)
            return self._project_operation(('9L', '9AA', '9AB', '9AD', '9AE'),lambda *p:trial_v7_start(session,*p,web=web))
        def done(receipt):
            self.status.set(_t(self,'RU/EN v7: временная проба включена; проверяйте экраны.'))
            self._show_language_inventory(receipt,title='RU/EN v7 — временная проба 9AF',
                 initialfile='BE6500_RUEN_9AF_V7_TRIAL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v7: проверка копий, исходных файлов и RAM-монтирование…'),operation,done)

    def _inspect_ruen_v7_state(self):
        """Classify the state after an uncertain 9AF attempt; read only."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),
                _t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        session=self.ssh
        def operation():return inspect_v7_state(session)
        def done(report):
            self.status.set(_t(self,'RU/EN v7: состояние временных файлов проверено, без изменений.'))
            self._show_language_inventory(report,title='9AF — состояние RAM после ошибки',
                      initialfile='BE6500_RUEN_9AF_STATE_READONLY.txt')
        self._job(_t(self,'RU/EN v7: только чтение состояния временных монтирований…'),operation,done)

    def _inspect_ruen_v7_preflight(self):
        """9AF FIX2: report the exact read-only gate, never retry mounting."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),
                _t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self,'RU/EN v7 — уточнение причины'),
            _t(self,'Проверить только чтением, какое условие блокирует пробную RU/EN v7? '
               'Будет использован единый ZIP или архивы 9L, 9AA и 9AD. '
               'Монтирование, загрузка файлов и изменение роутера не выполняются.')):
            return
        if not getattr(self,'project_path',''):
            paths=[]
            for caption in ('Выберите приватную копию 9L','Выберите приватную копию 9AA',
                            'Выберите приватную копию экранов 9AD'):
                p=filedialog.askopenfilename(parent=self,title=_t(self,caption),filetypes=[('ZIP','*.zip')])
                if not p:return
                paths.append(p)
        else:
            paths=[]
        session=self.ssh
        def operation():
            if paths:return inspect_v7_preflight_fix2(session,*paths)
            return self._project_operation(('9L', '9AA', '9AD'),lambda *p:inspect_v7_preflight_fix2(session,*p))
        def done(report):
            self.status.set(_t(self,'RU/EN v7: точная предварительная проверка завершена без изменений.'))
            self._show_language_inventory(report,title='9AF — причина отказа (чтение)',
                initialfile='BE6500_RUEN_9AF_PREFLIGHT_FIX2_READONLY.txt')
        self._job(_t(self,'RU/EN v7: выяснение причины отказа, только чтение…'),operation,done)

    def _cancel_ruen_v7_9af(self):
        """9AF: remove ONLY our verified RAM mounts after returning to zh_cn."""
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh,'verified',False)
                        or web_identity_fallback_possible(self.ssh,self.web))):
            messagebox.showwarning(_t(self,'Доступ'),_t(self,'Нужен подтверждённый SSH/root на RN02 / 1.0.64.'))
            return
        if not messagebox.askyesno(_t(self,'RU/EN v7 — отмена пробы 9AF'),
              _t(self,'В веб-интерфейсе уже выбран китайский язык (简体中文)? '
                  'Manager проверит zh_cn и снимет только четыре собственных временных '
                  'монтирования. При неизвестном состоянии остановится. Продолжить?')):
            return
        session,web=self.ssh,self.web
        def operation():return trial_v7_cancel(session,web=web)
        def done(receipt):
            self.status.set(_t(self,'RU/EN v7: временная локализация снята.'))
            self._show_language_inventory(receipt,title='RU/EN v7 — отмена 9AF',
                 initialfile='BE6500_RUEN_9AF_V7_CANCEL_RECEIPT.txt')
        self._job(_t(self,'RU/EN v7: точное снятие временных монтирований…'),operation,done)

    def _inspect_xmir_boot_9t(self):
        if self.busy or not self.ssh_ready or self.ssh is None or self.web is None or self.current_ip != self.ip.get().strip():
            return
        session, web = self.ssh, self.web
        def operation():
            return inspect_secure_aliases(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, 'Этап 9W: сверка завершена; роутер не изменён'))
            self._show_language_inventory(report, title='Этап 9W — связь защищённых каталогов', initialfile='BE6500_XMiR_Stage9W_READONLY.txt')
        self._job(_t(self, 'Этап 9W: проверка каталогов только чтением…'), operation, done)

    def _trial_xmir_marker_9x(self):
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            return
        if not messagebox.askyesno(
            _t(self, '9X-A — проверка сохранения после перезагрузки'),
            _t(self, 'При первом запуске будет создан один новый контрольный файл (37 байт) '
                'в защищённом /data/etc. Действующие cron, firewall, SSH и XMiR не меняются. '
                'После первой квитанции самостоятельно выполните штатную перезагрузку роутера. '
                'При следующем запуске эта же кнопка проверит файл и удалит его. '
                'При ошибке повторная запись заблокирована. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():
            return run_marker(session, verified_web=web)
        def done(report):
            self.status.set(_t(self, '9X-A: шаг выполнен; проверьте квитанцию'))
            self._show_language_inventory(report, title='Этап 9X-A — проба сохранения защищённого хранилища',
                 initialfile='BE6500_XMiR_Stage9X_A.txt')
        self._job(_t(self, 'Этап 9X-A: ограниченная проверка хранения…'), operation, done)

    def _cancel_xmir_marker_9x(self):
        if (self.busy or not self.ssh_ready or self.ssh is None or self.web is None
                or self.current_ip != self.ip.get().strip()
                or not (getattr(self.ssh, 'verified', False)
                        or web_identity_fallback_possible(self.ssh, self.web))):
            return
        if not messagebox.askyesno(
                _t(self, 'Подтвердить отмену пробы 9X-A'),
                _t(self, 'Будет удалён только наш контрольный файл, если совпадут имя, '
                    'размер, права и SHA-256. Другие файлы останутся неизменными. Продолжить?')):
            return
        session, web = self.ssh, self.web
        def operation():return run_marker(session, verified_web=web, cancel=True)
        def done(report):
            self.status.set(_t(self, '9X-A: отмена завершена; проверьте квитанцию'))
            self._show_language_inventory(report, title='Этап 9X-A — отмена пробы',
                 initialfile='BE6500_XMiR_Stage9X_A_CANCEL.txt')
        self._job(_t(self, 'Этап 9X-A: точечная отмена…'), operation, done)

    def _verify_xmir_9h_offline(self):
        """Stage 9H: verify both PRIVATE backups locally; never read the router."""
        if self.busy:
            return
        path9e=filedialog.askopenfilename(
            parent=self, title=_t(self, 'Этап 9H — выбрать частную копию файлов 9E'),
            filetypes=[('ZIP', '*.zip')])
        if not path9e:
            return
        path9g=filedialog.askopenfilename(
            parent=self, title=_t(self, 'Этап 9H — выбрать частную копию UCI 9G'),
            filetypes=[('ZIP', '*.zip')])
        if not path9g:
            return
        def operation():
            return verify_offline_backups(path9e,path9g)
        def done(report):
            self.status.set(_t(self, 'Обе частичные копии проверены на ПК; откат ещё не готов'))
            self._log(_t(self, 'Этап 9H: проверка завершена без связи с роутером; удаление запрещено.'))
            self._show_language_inventory(report,
                title='Этап 9H — проверка копий 9E/9G (офлайн)',
                initialfile='BE6500_XMiR_Stage9H_OFFLINE_GATE_READONLY.txt')
        self._job(_t(self, 'Этап 9H: проверка двух частных ZIP только на ПК…'), operation, done)

    def _show_language_inventory(self, report, title=None, initialfile=None):
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, title or 'Отчёт о старой локализации (только чтение)'))
        dialog.geometry('780x640')
        dialog.configure(bg=BG)
        content = ttk.Frame(dialog, padding=15)
        content.pack(fill='both', expand=True)
        result = report.text(self.language.get())
        editor = tk.Text(content, wrap='none', height=24, bg=FIELD, fg=FG,
                         font=('Consolas', 10), borderwidth=0)
        editor.insert('1.0', result)
        editor.configure(state='disabled')
        editor.pack(fill='both', expand=True)
        bar = ttk.Frame(content)
        bar.pack(fill='x', pady=(10,0))
        def save_report():
            target = filedialog.asksaveasfilename(parent=dialog,
                title=_t(self, 'Сохранить отчёт о локализации'),
                defaultextension='.txt', filetypes=[('Text', '*.txt')],
                initialfile=initialfile or 'BE6500_Language_Inventory_READONLY.txt')
            if not target:
                return
            try:
                Path(target).write_text(result, encoding='utf-8')
            except OSError:
                messagebox.showwarning(_t(self, 'Ошибка'),
                    _t(self, 'Не удалось сохранить отчёт.'), parent=dialog)
        ttk.Button(bar, text=_t(self, 'Сохранить отчёт'),
                   command=save_report).pack(side='left')
        ttk.Button(bar, text=_t(self, 'Закрыть'),
                   command=dialog.destroy).pack(side='right')
        dialog.transient(self)

    def _inspect_ssh_boot(self):
        """Small read-only preflight for approved permanent-SSH plan, stage 2."""
        if not self.ssh_ready or not self.ssh or not self.web:
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Сначала проверьте вход root по SSH.'))
            return
        if self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        sess, web = self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_ssh_boot(sess)
        def done(report):
            for line in report.lines():
                self._log(line)
            self.status.set('Признаки запуска SSH проверены. Изменений нет.')
        self._job('Проверка признаков постоянного SSH (без изменений)…', operation, done)

    def _install_ssh_persistence(self):
        """Inspect exact ownership BEFORE prompting; never overwrite a prior install."""
        if not self.ssh_ready or not self.ssh or not self.web or self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Сначала проверьте роутер и вход root.'))
            return
        sess, web = self.ssh, self.web
        def examine():
            web.recheck()
            state = inspect_persistent_ssh_state(sess)
            # Read-only key state; the actual install rechecks it again.
            boot = inspect_ssh_boot(sess) if state == 'free' else None
            return state, boot
        def inspected(outcome):
            state, boot = outcome
            self.ssh_persist_state = state
            self._report_ssh_persistence(state)
            if state == 'ours':
                messagebox.showinfo(_t(self, 'Постоянный SSH'),
                    _t(self, 'Постоянный SSH уже настроен. Повторная установка не требуется.'))
                return
            if state == 'occupied':
                messagebox.showwarning(_t(self, 'Постоянный SSH'),
                    _t(self, 'Место настройки занято или обнаружена неполная/другая конфигурация. '
                    'Повторная установка заблокирована; существующие файлы не изменены.'))
                return
            if state != 'free':
                messagebox.showwarning(_t(self, 'Постоянный SSH'),
                    _t(self, 'Состояние постоянного SSH не удалось подтвердить. Установка остановлена.'))
                return
            needs_key = boot is not None and boot.current_host_key in ('empty', 'missing')
            key_notice = (
                'Штатный RSA-ключ отсутствует или пуст. Manager СОЗДАСТ НОВЫЙ ключ '
                'через dropbearkey только в собственной закрытой папке /data.\n'
                'После перезагрузки отпечаток SSH-ключа изменится: его нужно '
                'проверить, прежде чем доверять новому ключу.\n\n'
                if needs_key else
                'Исправный штатный SSH-ключ будет скопирован в собственную закрытую папку.\n\n'
            )
            if not messagebox.askyesno(
                _t(self, 'Постоянный SSH — запись в /data и конфигурацию firewall'),
                _t(self, 'Это действие ИЗМЕНИТ сохраняемые данные роутера.\n\n'
                'Создаст /data/be6500_ssh и UCI-раздел firewall.be6500_ssh.\n')
                + _t(self, key_notice)
                + _t(self,
                'Не изменяет штатный файл SSH-ключа, системный скрипт Dropbear, '
                'NVRAM и пароль root.\n'
                'Не перезагружает роутер и не останавливает работающий SSH.\n\n'
                'При обрыве SSH установка может остаться неполной; повторять автоматически нельзя.\n\n'
                'Подтверждаете установку постоянного SSH?'),
                parent=self):
                return
            def install():
                web.recheck()
                # Rechecking is essential: inspect + user confirmation leaves
                # a time window. Existing install_persistent_ssh rechecks all
                # guards and refuses occupied slot before ANY write.
                return install_persistent_ssh(sess)
            def installed(key_origin):
                self.ssh_persist_state = 'ours'
                self.persist_state.set('Постоянный SSH: механизм установлен; после перезагрузки не проверен')
                self._log('Механизм постоянного SSH записан и параметры проверены. '
                          'Автозапуск ПОСЛЕ перезагрузки ещё НЕ подтверждён.')
                if key_origin == 'generated':
                    self._log('НОВЫЙ SSH-КЛЮЧ СОЗДАН в /data. После перезагрузки отпечаток '
                              'SSH изменится; проверяйте новый отпечаток перед подтверждением доверия.')
                    messagebox.showwarning(_t(self, 'Новый SSH-ключ'), _t(self,
                        'НОВЫЙ SSH-КЛЮЧ СОЗДАН.\n\n'
                        'После перезагрузки отпечаток SSH-ключа изменится. '
                        'Не игнорируйте предупреждение о смене ключа: '
                        'убедитесь, что подключаетесь именно к своему роутеру, '
                        'и проверьте новый отпечаток.\n'
                        'Работу постоянного SSH после перезагрузки ещё нужно проверить.'),
                        parent=self)
                self._log('Не запускайте установку повторно. Следующий шаг — отдельная проверочная перезагрузка.')
                self.status.set('Постоянный SSH настроен; ждёт проверки после перезагрузки')
            self._job('Установка постоянного SSH (с подтверждением)…', install, installed)
        self._job('Проверка существующего постоянного SSH…', examine, inspected)

    def _remove_ssh_persistence(self):
        if not self.ssh_ready or not self.ssh or not self.web or self.current_ip != self.ip.get().strip():
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Сначала проверьте роутер и вход root.'))
            return
        if not messagebox.askyesno(
            _t(self, 'Отмена постоянного SSH — запись в firewall и /data'),
            _t(self, 'Удалить ТОЛЬКО нашу точную запись firewall.be6500_ssh и три созданных '
            'нами файла из /data/be6500_ssh?\n\n'
            'Штатный Dropbear и текущий работающий SSH не останавливаются.\n'
            'После следующей перезагрузки SSH, вероятно, снова будет закрыт.\n'
            'Если файлы или UCI изменены кем-то ещё, отмена остановится без их удаления.\n\n'
            'Подтверждаете отмену?'),
        ):
            return
        sess, web = self.ssh, self.web
        def operation():
            web.recheck()
            uninstall_persistent_ssh(sess)
            return True
        def done(_):
            self.ssh_persist_state = 'free'
            self.persist_state.set('Постоянный SSH: наш механизм удалён')
            self._log('Наш механизм постоянного SSH удалён. Текущий SSH не остановлен.')
            self.status.set('Отмена постоянного SSH подтверждена')
        self._job('Отмена нашего механизма постоянного SSH…', operation, done)

    def _inspect_backup(self):
        if not self.ssh_ready or not self.ssh or not self.web:
            messagebox.showwarning(_t(self, 'Доступ'), _t(self, 'Сначала подтвердите root-доступ по SSH.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        self.backup_plan = None
        self.topology = None
        self.backup_description.set('Проверка разделов…')
        sess, web = self.ssh, self.web
        def operation():
            web.recheck()
            plan = inspect_backup(sess)
            topo = inspect_topology(sess, plan.layout_fingerprint)
            return plan, topo
        def done(result):
            plan, topo = result
            self.backup_plan = plan
            self.topology = topo
            megabytes = lambda n: f'{n / 1024**2:.1f} МиБ'
            critical = ', '.join(f'mtd{p.number} ({p.name})' for p in plan.critical) or 'НЕ НАЙДЕНЫ'
            self.backup_description.set(f'Найдено разделов: {len(plan.partitions)}; '
                f'общий объём {megabytes(plan.total_bytes)}. '
                f'По именам распознано заводских: {len(plan.critical)}.')
            self.status.set('Разделы NAND/UBI проверены. Копирования не было.')
            self._log(f'Карта /proc/mtd: {len(plan.partitions)} разделов, {megabytes(plan.total_bytes)}.')
            self._log('Предположительно заводские: ' + critical)
            if any(p.name.casefold() in ('kernel', 'ubi_rootfs', 'cfg') for p in plan.partitions):
                self._log('ВНИМАНИЕ: kernel / ubi_rootfs / cfg могут быть логическими представлениями UBI; '
                          'не запускайте «Все разделы» без отдельной проверки.')
            for ubi, parent in topo.ubi_devices:
                self._log(f' • ubi{ubi} → mtd{parent}')
            self._show_inventory(plan, topo)
        self._job('Проверка разделов NAND/UBI (без копирования)…', operation, done)

    def _inspect_topology(self):
        """Read-only sysfs diagnostic. Does not copy partition contents."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.backup_plan:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте SSH root и список разделов.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        plan, sess, web = self.backup_plan, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_topology(sess, plan.layout_fingerprint)
        def done(topo):
            self.topology = topo
            self.status.set('Структура MTD/UBI прочитана; копирования не было')
            self._log('Диагностика MTD/UBI получена из sysfs (только метаданные):')
            for number in (17, 19, 20, 21, 23, 24, 25, 26):
                part = next((p for p in topo.plan.partitions if p.number == number), None)
                if part:
                    self._log(f' • mtd{number} ({part.name}): тип={topo.type_for(number) or "неизвестен"}, '
                              + topo.classification(number))
            for ubi, parent in topo.ubi_devices:
                self._log(f' • ubi{ubi} → mtd{parent}')
            for ubi, vol, name in topo.ubi_volumes:
                self._log(f' • ubi{ubi}_{vol}: {name}')
            self._log('Копирование ВСЕХ разделов заблокировано до отдельной проверки.')
            self._show_topology(topo)
        self._job('Проверка типов MTD и томов UBI (без копирования)…', operation, done)

    def _show_topology(self, topo):
        """Show a copyable, redacted report; no SN, IP or passwords."""
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Типы MTD и тома UBI — только чтение'))
        dialog.configure(bg=PANEL)
        dialog.geometry('770x620')
        dialog.minsize(600,450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Структура MTD/UBI по sysfs'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='none', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        report = '\n'.join(topo.lines()) + '\n'
        area.insert('1.0', report)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(report)))\
            .pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_flash_health(self):
        """Read sysfs-only NAND/UBI status, never touch flash contents."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_flash_health(sess, topo)
        def done(report):
            self.status.set('Диагностика NAND/UBI выполнена; копирования не было')
            self._log('Параметры NAND/UBI прочитаны из sysfs (только метаданные).')
            self._log('Заключение: ' + report.assessment()[1])
            for idx in (19, 20, 22, 23):
                self._log(f' • mtd{idx}: состояние см. в подробном отчёте')
            self._log('Запись в flash, чтение содержимого разделов и изменение настроек не выполнялись.')
            self._show_flash_health(report)
        self._job('Проверка состояния NAND/UBI (без копирования)…', operation, done)

    def _show_flash_health(self, report):
        """Scrollable and copyable, no passwords, SN or flash contents."""
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Диагностика и проверка NAND — только чтение'))
        dialog.configure(bg=PANEL)
        dialog.geometry('860x670')
        dialog.minsize(650, 460)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Счётчики NAND/UBI — без полного теста памяти'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='none', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        contents = '\n'.join(report.lines()) + '\n'
        area.insert('1.0', contents)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(contents))).pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_mount_usage(self):
        """Read a sanitized snapshot of /proc/mounts; never open flash devices."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_mount_usage(sess, topo)
        def done(report):
            self.status.set('Использование MTD/UBI проверено; копирования не было')
            self._log('Сведения о монтировании собраны из /proc/mounts (без содержимого файлов).')
            self._log(' • ubi0 → mtd19; ubi1 → mtd23; mtd20 не подключён к UBI.')
            self._log(' • Текущее монтирование не определяет активный слот загрузчика.')
            self._show_mount_usage(report)
        self._job('Проверка использования системных разделов (без копирования)…', operation, done)

    def _show_mount_usage(self, report):
        """Show only allowlisted labels from the parsed mount snapshot."""
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Использование системных разделов — только чтение'))
        dialog.configure(bg=PANEL)
        dialog.geometry('810x630')
        dialog.minsize(640, 450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'MTD/UBI: используемые системные монтирования'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='none', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        content = '\n'.join(report.lines()) + '\n'
        area.insert('1.0', content)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_live_ubi(self):
        """Preflight metadata of live UBI filesystems without opening devices."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_live_ubi(sess, topo)
        def done(report):
            self.status.set('Режимы активных UBI проверены; копирования не было')
            self._log('Проверены ro/rw для / и /data, типы устройств /dev/ubi* (без чтения данных).')
            self._log(' • Активные MTD19/MTD23 не копировались; UBI не отключались.')
            self._show_live_ubi(report)
        self._job('Проверка активных UBI и режима монтирования (только метаданные)…', operation, done)

    def _show_live_ubi(self, report):
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Активные UBI — диагностика без копирования'))
        dialog.configure(bg=PANEL)
        dialog.geometry('850x620')
        dialog.minsize(640,450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Активные UBI, режимы монтирования и устройства'),
                  style='Panel.TLabel', font=('Segoe UI Semibold',12)).pack(anchor='w',pady=(0,10))
        scroll = ttk.Scrollbar(frame,orient='vertical')
        scroll.pack(side='right',fill='y')
        area = tk.Text(frame,bg='#101923',fg=FG,font=('Consolas',10),
                       wrap='none',yscrollcommand=scroll.set,padx=10,pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both',expand=True)
        contents = '\n'.join(report.lines()) + '\n'
        area.insert('1.0',contents)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame,style='Panel.TFrame')
        buttons.pack(fill='x',pady=(12,0))
        ttk.Button(buttons,text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(),dialog.clipboard_append(contents))).pack(side='left')
        ttk.Button(buttons,text=_t(self, 'Закрыть'),command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>',lambda e:dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_data_backup_preflight(self):
        """Check tar availability and /data mount metadata, without reading files."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        sess, topo, web = self.ssh, self.topology, self.web
        def operation():
            web.recheck()
            return inspect_data_backup_preflight(sess, topo)
        def done(report):
            self.status.set('/data: возможности файлового резервирования проверены, копий нет')
            self._log('Проверены /data, tar --help и количество вложенных монтирований.')
            self._log('Файлы /data и NAND не читались; архивирование не выполнялось.')
            self._show_data_backup_preflight(report)
        self._job('Проверка готовности файлового копирования /data (без копирования)…',operation,done)

    def _show_data_backup_preflight(self, report):
        dialog=tk.Toplevel(self)
        dialog.title(_t(self, 'UBIFS /data — диагностика без копирования'))
        dialog.configure(bg=PANEL)
        dialog.geometry('880x620')
        dialog.minsize(640,450)
        dialog.transient(self)
        frame=ttk.Frame(dialog,style='Panel.TFrame',padding=16)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame,text=_t(self, 'Готовность файловой копии активной UBIFS'),style='Panel.TLabel',
                  font=('Segoe UI Semibold',12)).pack(anchor='w',pady=(0,10))
        scroll=ttk.Scrollbar(frame,orient='vertical')
        scroll.pack(side='right',fill='y')
        area=tk.Text(frame,bg='#101923',fg=FG,font=('Consolas',10),wrap='word',
                     yscrollcommand=scroll.set,padx=10,pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both',expand=True)
        contents='\n'.join(report.lines())+'\n'
        area.insert('1.0',contents)
        area.configure(state='disabled')
        buttons=ttk.Frame(frame,style='Panel.TFrame')
        buttons.pack(fill='x',pady=(12,0))
        ttk.Button(buttons,text=_t(self, 'Скопировать отчёт'),
                   command=lambda:(dialog.clipboard_clear(),dialog.clipboard_append(contents))).pack(side='left')
        ttk.Button(buttons,text=_t(self, 'Закрыть'),command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>',lambda e:dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_data_strategy(self):
        """Read tar help and mount metadata only; no archive and no /data traversal."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        def operation():
            try:
                self.web.recheck()
            except SafetyError:
                raise
            except Exception as exc:
                raise data_strategy_fault('проверка модели через веб-интерфейс', exc) from None
            return inspect_data_strategy(self.ssh, self.topology)
        def done(report):
            self._log('Возможности tar и вложенные монтирования проверены без чтения /data.')
            self.status.set('Диагностика стратегии /data выполнена; архивирования не было')
            self._show_data_backup_preflight(report)
        self._job('Проверка tar и исключений для /data (без копирования)…',operation,done)

    def _inspect_tar_fixture(self):
        """Test only artificial files on a verified RAM-only tmpfs. No /data reads."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        if not messagebox.askyesno(_t(self, 'Искусственный тест tar — временные записи в RAM'),
            _t(self, 'Программа сначала проверит, что /tmp — отдельный tmpfs (оперативная память).\n'
            'ТОЛЬКО если это подтверждено, в /tmp будут созданы несколько небольших '
            'ИСКУССТВЕННЫХ файлов и временный tar-архив. После проверки они будут удалены.\n\n'
            'Настоящий /data и вложенное монтирование не читаются; NAND, UBI, пароли и '
            'конфигурация не изменяются. Никаких mount/remount и реального бэкапа.\n\n'
            'Это проверка параметра --exclude на искусственном каталоге, а не '
            'проверка сохранения всех атрибутов или консистентности UBIFS. Продолжить?'),
            parent=self):
            return
        session, topology, web = self.ssh, self.topology, self.web
        def operation():
            web.recheck()
            return inspect_tar_fixture(session, topology)
        def done(report):
            if report.result == 'pass':
                self.status.set('Тест tar --exclude на искусственных данных успешно завершён')
                self._log('tar --exclude: искусственный подкаталог исключён; временные данные удалены.')
            else:
                self.status.set('Тест tar не проведён или завершён без подтверждения исключений')
                self._log('Тест tar: исключение не подтверждено; архивирование /data запрещено.')
            self._show_data_backup_preflight(report)
        self._job('Тест tar --exclude на искусственных данных в RAM (не /data)…', operation, done)

    def _probe_ubi_root_page(self):
        """Read two logical UBI pages; refuse if topology/mounts change."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        if not messagebox.askyesno(_t(self, 'Проба активной SquashFS (только чтение)'),
            _t(self, 'Будет прочитан только логический том /dev/ubi0_1, два раза по 2048 байт.\n'
            'Физический mtd19 и том /data открываться не будут.\n'
            'На компьютер данные не сохраняются.\n\n'
            'Используется dd только с входным if=, без выходного файла.\n'
            'Ядро UBI может выполнять собственное фоновое обслуживание.\n'
            'Никаких наших команд записи или перезагрузки.\n\n'
            'Это проба, а НЕ резервное копирование. Продолжить?'), parent=self):
            return
        sess, topo, web = self.ssh, self.topology, self.web
        def operation():
            web.recheck()
            return probe_ubi_root_page(sess, topo, self.cancel)
        def done(report):
            self.status.set('Проба логического тома ubi0_1 завершена; копий нет')
            self._log('ubi0_1: два чтения по 2048 байт совпали; SquashFS подтверждена.')
            self._log('Логический том проверен только на первой странице; дампа нет.')
            self._show_ubi_root_probe(report)
        self._job('Проба SquashFS на ubi0_1 (2 × 2048 байт)…', operation, done)

    def _backup_ubi_root(self):
        """Dedicated read-only logical UBI volume backup, not a physical MTD dump."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        parent = filedialog.askdirectory(title='Выберите папку для логической копии ubi0_1')
        if not parent:
            return
        if not messagebox.askyesno(_t(self, 'Логический том SquashFS — только чтение'),
            _t(self, 'Будет дважды прочитан только /dev/ubi0_1: по 29 204 480 байт.\n'
            'Два прохода по SSH, один файл на ПК и контрольная сумма SHA-256.\n'
            'Перед чтением и после будут повторно проверены MTD/UBI, ECC и монтирование.\n\n'
            'Работающий /data и физический NAND mtd19 не открываются.\n'
            'Ядро UBI может выполнять внутреннее обслуживание даже при чтении.\n'
            'Программа не записывает данные в роутер и не меняет SSH.\n\n'
            'Это копия логического тома, НЕ физический образ NAND для прошивки.\n\nНачать?'), parent=self):
            return
        sess,web,topo,ip=self.ssh,self.web,self.topology,self.current_ip
        def operation():
            web.recheck()
            return backup_ubi_root(sess,topo,Path(parent),ip,self.cancel,
                lambda x:self.q.put(('log',x)),
                lambda a,b:self.q.put(('progress',(a,b))))
        def done(result):
            self.backup_path=result.folder
            self.status.set('ubi0_1: логический том сохранён и дважды проверен')
            self._log(f'ubi0_1: файлы сохранены в: {result.folder}')
            self._log('Контроль: два полных чтения и локальная SHA-256 совпали.')
            self._log('НЕ физический NAND-образ mtd19; файл не готов для прошивки!')
            messagebox.showinfo(_t(self, 'Логическая копия ubi0_1 готова'),
                _t(self, f'Том ubi0_1 сохранён: {result.folder}\n\n'
                'Два полных чтения и локальная SHA-256 совпали.\n'
                'Это НЕ физическая копия mtd19. См. manifest.json.'),parent=self)
        self._job('Резервирование активного логического тома ubi0_1 (2 прохода)…',operation,done)

    def _show_ubi_root_probe(self, report):
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Проба активного тома UBI: ubi0_1'))
        dialog.configure(bg=PANEL)
        dialog.geometry('850x550')
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Проверка чтения логического тома SquashFS'),
                  style='Panel.TLabel',font=('Segoe UI Semibold',12)).pack(anchor='w',pady=(0,9))
        area=tk.Text(frame,bg='#101923',fg=FG,font=('Consolas',10),wrap='word',padx=10,pady=9)
        area.pack(fill='both',expand=True)
        content='\n'.join(report.lines())+'\n'
        area.insert('1.0',content)
        area.configure(state='disabled')
        buttons=ttk.Frame(frame,style='Panel.TFrame')
        buttons.pack(fill='x',pady=(12,0))
        ttk.Button(buttons,text=_t(self, 'Скопировать отчёт'),
                   command=lambda:(dialog.clipboard_clear(),dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons,text=_t(self, 'Закрыть'),command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>',lambda e:dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_boot_flags(self):
        """Read only 4 fixed, non-secret boot flags; never change boot slot."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_boot_flags(sess, topo)
        def done(report):
            self.status.set('Загрузочные флаги прочитаны; изменений нет')
            self._log('Прочитаны 4 фиксированных загрузочных флага (nvram get, только чтение).')
            self._log(' • Слот после следующей перезагрузки не предсказывается.')
            self._log(' • Полный NVRAM, SN и пароли не читались; запись не выполнялась.')
            self._show_boot_flags(report)
        self._job('Проверка загрузочных флагов (без изменения)…', operation, done)

    def _show_boot_flags(self, report):
        """Display a redacted, copyable flags report."""
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Загрузочные флаги — только чтение'))
        dialog.configure(bg=PANEL)
        dialog.geometry('830x615')
        dialog.minsize(630, 450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Состояние загрузочных слотов (без изменения)'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='none', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        content = '\n'.join(report.lines()) + '\n'
        area.insert('1.0', content)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_nand_tools(self):
        """Check fixed tool/device types; never execute a NAND dump."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_nand_tools(sess, topo)
        def done(report):
            self.status.set('Инструменты NAND проверены; чтения разделов не было')
            self._log('Проверены наличие команд nanddump/mtdinfo/ubinfo и типы /dev/mtd*.')
            self._log(' • Утилиты резервирования не запускались; запись во flash не выполнялась.')
            self._show_nand_tools(report)
        self._job('Проверка наличия NAND-инструментов (без копирования)…', operation, done)

    def _show_nand_tools(self, report):
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Инструменты NAND — только проверка наличия'))
        dialog.configure(bg=PANEL)
        dialog.geometry('850x620')
        dialog.minsize(640, 450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Доступность NAND-инструментов и устройств'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='none', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        content = '\n'.join(report.lines()) + '\n'
        area.insert('1.0', content)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _inspect_nand_capabilities(self):
        """Call nanddump --help only, with no MTD device or data transfer."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        topo, sess, web = self.topology, self.ssh, self.web
        def operation():
            web.recheck()
            return inspect_nand_capabilities(sess, topo)
        def done(report):
            self.status.set('Справка nanddump проверена; копирования не было')
            self._log('Проверена справка nanddump --help: только наличие параметров.')
            self._log(' • NAND не читалась, запись во flash не выполнялась.')
            self._show_nand_capabilities(report)
        self._job('Проверка параметров nanddump (--help, без копирования)…', operation, done)

    def _show_nand_capabilities(self, report):
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Параметры nanddump — без чтения NAND'))
        dialog.configure(bg=PANEL)
        dialog.geometry('900x610')
        dialog.minsize(640, 450)
        dialog.transient(self)
        frame = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=_t(self, 'Упоминания параметров в справке nanddump'), style='Panel.TLabel',
                  font=('Segoe UI Semibold', 12)).pack(anchor='w', pady=(0,10))
        scroll = ttk.Scrollbar(frame, orient='vertical')
        scroll.pack(side='right', fill='y')
        area = tk.Text(frame, bg='#101923', fg=FG, font=('Consolas', 10),
                       wrap='word', yscrollcommand=scroll.set, padx=10, pady=9)
        scroll.configure(command=area.yview)
        area.pack(fill='both', expand=True)
        content = '\n'.join(report.lines()) + '\n'
        area.insert('1.0', content)
        area.configure(state='disabled')
        buttons = ttk.Frame(frame, style='Panel.TFrame')
        buttons.pack(fill='x', pady=(12,0))
        ttk.Button(buttons, text=_t(self, 'Скопировать отчёт'),
                   command=lambda: (dialog.clipboard_clear(), dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons, text=_t(self, 'Закрыть'), command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _probe_nand_page(self):
        """Opt-in bounded NAND read. Never creates files or unlocks full backups."""
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Диагностика'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменён: повторите диагностику.'))
            return
        if not messagebox.askyesno(_t(self, 'Первое чтение NAND — подтверждение'),
            _t(self, 'Будет дважды прочитана только ПЕРВАЯ СТРАНИЦА mtd20 (rootfs_1): '
            'по 2048 байт, суммарно 4096 байт.\n\n'
            'Используется nanddump с ECC и без OOB. '
            'Данные будут отброшены после проверки; копии на диск не создаются.\n\n'
            'Записи в NAND, переключения слотов и перезагрузки нет.\n\n'
            'Подтвердить пробное чтение?'), parent=self):
            return
        topo,sess,web=self.topology,self.ssh,self.web
        def operation():
            web.recheck()
            return probe_mtd20_page(sess,topo,self.cancel)
        def done(report):
            self.status.set('Проба nanddump для mtd20 прошла; копий не создавалось')
            self._log('mtd20: два чтения по 2048 байт совпали; ECC без новых ошибок.')
            self._log('Файл копии НЕ создавался. Полное резервирование пока заблокировано.')
            self._show_nand_page(report)
        self._job('Пробное чтение NAND mtd20 (2 × 2048 байт)…', operation, done)

    def _show_nand_page(self, report):
        dialog=tk.Toplevel(self)
        dialog.title(_t(self, 'Пробное чтение NAND mtd20'))
        dialog.configure(bg=PANEL)
        dialog.geometry('850x430')
        dialog.transient(self)
        frame=ttk.Frame(dialog,style='Panel.TFrame',padding=16)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame,text=_t(self, 'Проверка nanddump на одной странице NAND'),
                  style='Panel.TLabel',font=('Segoe UI Semibold',12)).pack(anchor='w',pady=(0,9))
        area=tk.Text(frame,bg='#101923',fg=FG,font=('Consolas',10),wrap='word',padx=10,pady=9)
        area.pack(fill='both',expand=True)
        content='\n'.join(report.lines())+'\n'
        area.insert('1.0',content)
        area.configure(state='disabled')
        buttons=ttk.Frame(frame,style='Panel.TFrame')
        buttons.pack(fill='x',pady=(12,0))
        ttk.Button(buttons,text=_t(self, 'Скопировать отчёт'),
                   command=lambda:(dialog.clipboard_clear(),dialog.clipboard_append(content))).pack(side='left')
        ttk.Button(buttons,text=_t(self, 'Закрыть'),command=dialog.destroy).pack(side='right')
        dialog.bind('<Escape>',lambda e:dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _backup_mtd20(self):
        # Separate dedicated path, not the legacy logical dd/mtdblock exporter.
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'Адрес изменился: повторите диагностику.'))
            return
        parent = filedialog.askdirectory(title='Выберите папку для копии mtd20')
        if not parent:
            return
        if not messagebox.askyesno(_t(self, 'NAND rootfs_1 — подтверждение чтения'),
            _t(self, 'Будет прочитан ТОЛЬКО mtd20 (rootfs_1), 42 МиБ.\n'
            'Через nanddump с ECC и без OOB: два полных чтения, всего 84 МиБ по SSH.\n'
            'На компьютер сохранится один файл 42 МиБ и manifest.json.\n\n'
            'Перед чтением и после него будут проверены NAND, UBI и монтирование.\n'
            'Никакой записи в роутер, смены слота или перезагрузки.\n\n'
            'Это НЕ готовый образ NAND для восстановления/прошивки.\n\nНачать?'), parent=self):
            return
        sess, web, topo, ip = self.ssh, self.web, self.topology, self.current_ip
        def operation():
            web.recheck()
            return backup_mtd20(sess, topo, Path(parent), ip, self.cancel,
                lambda x: self.q.put(('log', x)),
                lambda a, b: self.q.put(('progress', (a, b))))
        def done(result):
            self.backup_path = result.folder
            self.status.set('mtd20: 42 МиБ сохранены и дважды проверены')
            self._log(f'mtd20: файлы сохранены в: {result.folder}')
            self._log('Контроль: два независимых чтения и локальная SHA-256 совпали.')
            self._log('НЕ готовый для прошивки NAND-образ (нет OOB/ECC)!')
            messagebox.showinfo(_t(self, 'Проверка mtd20 завершена'),
                _t(self, f'mtd20 (42 МиБ) сохранён: {result.folder}\n\n'
                'SHA-256 двух чтений совпал. Подробнее — manifest.json.\n'
                'Это data-only логический дамп, не готовый для восстановления NAND.'), parent=self)
        self._job('Резервирование mtd20 (2 × 42 МиБ, nanddump)…', operation, done)

    def _backup_mtd22(self):
        # Read-only data dump of the unmounted crash partition; NOT a recovery image.
        if not self.ssh_ready or not self.ssh or not self.web or not self.topology:
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала проверьте root и структуру MTD/UBI.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'Адрес изменился: повторите диагностику.'))
            return
        parent = filedialog.askdirectory(title='Выберите папку для копии mtd22 (crash)')
        if not parent:
            return
        if not messagebox.askyesno(_t(self, 'NAND crash — подтверждение чтения'),
            _t(self, 'Будет прочитан ТОЛЬКО mtd22 (crash), 0,5 МиБ.\n'
            'Два полных чтения nanddump: всего 1 МиБ через SSH.\n'
            'На ПК сохраняется один файл 0,5 МиБ и manifest.json.\n\n'
            'Crash может содержать чувствительные диагностические данные. Не публикуйте файл.\n'
            'Состояние раздела может изменяться при работе роутера; при несовпадении двух чтений\n'
            'операция остановится без успешного результата.\n\n'
            'В NAND нет записи, UBI и SSH не изменяются.\n'
            'Дамп без OOB не подходит для непосредственной прошивки.\n\nНачать?'), parent=self):
            return
        sess, web, topo, ip = self.ssh, self.web, self.topology, self.current_ip
        def operation():
            web.recheck()
            return backup_mtd22(sess, topo, Path(parent), ip, self.cancel,
                lambda x: self.q.put(('log', x)),
                lambda a,b: self.q.put(('progress',(a,b))))
        def done(result):
            self.backup_path = result.folder
            self.status.set('mtd22: 0,5 МиБ сохранены и дважды проверены')
            self._log(f'mtd22: файлы сохранены в: {result.folder}')
            self._log('Контроль: два независимых чтения и локальная SHA-256 совпали.')
            self._log('Не готовый для прошивки NAND-образ (нет OOB/ECC)!')
            messagebox.showinfo(_t(self, 'Проверка mtd22 завершена'),
                _t(self, f'mtd22 (0,5 МиБ) сохранён: {result.folder}\n\n'
                'SHA-256 двух чтений совпал. Подробнее — manifest.json.\n'
                'Возможны чувствительные диагностические данные. Не публикуйте дамп.'),parent=self)
        self._job('Резервирование mtd22 (2 × 0,5 МиБ, nanddump)…',operation,done)

    def _show_inventory(self, plan, topo=None):
        """Scrollable local inventory. Never executes a router command."""
        dialog = tk.Toplevel(self)
        dialog.title(_t(self, 'Разделы NAND/UBI — только чтение'))
        dialog.configure(bg=PANEL)
        dialog.geometry('700x570')
        dialog.minsize(560, 440)
        dialog.transient(self)
        content = ttk.Frame(dialog, style='Panel.TFrame', padding=16)
        content.pack(fill='both', expand=True)
        ttk.Label(content, text=_t(self, f'Карта разделов: {len(plan.partitions)}'),
                  style='Panel.TLabel', font=('Segoe UI Semibold', 12)).pack(anchor='w')
        ttk.Label(content,
                  text=_t(self, 'Значок [З] = возможный заводской раздел, определён ТОЛЬКО по имени (0:ART = ART).'),
                  style='PanelMuted.TLabel').pack(anchor='w', pady=(5,10))
        body = ttk.Frame(content, style='Panel.TFrame')
        body.pack(fill='both', expand=True)
        scroll = ttk.Scrollbar(body, orient='vertical')
        scroll.pack(side='right', fill='y')
        viewer = tk.Text(body, wrap='none', bg='#101923', fg=FG,
                         insertbackground=FG, font=('Consolas', 10),
                         yscrollcommand=scroll.set, relief='flat', padx=10, pady=9)
        scroll.configure(command=viewer.yview)
        viewer.pack(fill='both', expand=True)
        for part in plan.partitions:
            marker = '[З]' if part in plan.critical else '   '
            mtd_type = (topo.type_for(part.number) or '?') if topo else '?'
            viewer.insert('end', f'{marker}  mtd{part.number:<3}  '
                f'{part.size / 1024**2:>9.2f} МиБ   {part.name}  [{mtd_type}]\n')
        if topo:
            viewer.insert('end', '\nUBI-устройства:\n')
            for ubi, parent in topo.ubi_devices:
                viewer.insert('end', f'  ubi{ubi} → mtd{parent}\n')
            for ubi, volume, name in topo.ubi_volumes:
                viewer.insert('end', f'  ubi{ubi}_{volume}: {name}\n')
        viewer.configure(state='disabled')
        ttk.Label(content,
                  text=_t(self, 'ВНИМАНИЕ: распознавание по имени НЕ гарантирует обнаружение всех '
                       'уникальных данных RN02. Логические копии MTD не являются '
                       'проверенными восстановительными NAND-образами.'),
                  style='PanelMuted.TLabel', wraplength=645,
                  justify='left').pack(anchor='w', pady=(13,8))
        ttk.Button(content, text=_t(self, 'Закрыть список'), command=dialog.destroy).pack(anchor='e')
        dialog.bind('<Escape>', lambda e: dialog.destroy())
        dialog.grab_set()
        dialog.focus_set()

    def _backup_factory(self):
        """Always export just RN02 ART and bdata, irrespective of advanced scopes."""
        plan, topo = self.backup_plan, self.topology
        if not plan or not topo or topo.plan.layout_fingerprint != plan.layout_fingerprint:
            messagebox.showwarning(_t(self, 'Заводская копия'),
                _t(self, 'Сначала нажмите «Проверить разделы NAND/UBI».'))
            return
        try:
            chosen = plan.selected('critical')
            matched = {(p.number, canonical_partition_name(p.name)) for p in chosen}
            if len(chosen) != 2 or matched != {(17, 'art'), (21, 'bdata')}:
                raise SafetyError('Не подтверждены ровно mtd17 ART и mtd21 bdata. '
                                  'Копирование заводских данных заблокировано.')
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Заводская копия'), _t(self, str(exc)))
            return
        self._backup(scope_override='critical')

    def _backup(self, scope_override=None):
        plan = self.backup_plan
        if not self.ssh_ready or not self.ssh or not plan or not self.web:
            messagebox.showwarning(_t(self, 'Проверка'), _t(self, 'Сначала подтвердите root и проверьте список разделов.'))
            return
        if self.ip.get().strip() != self.current_ip:
            messagebox.showwarning(_t(self, 'Адрес'), _t(self, 'IP изменился: повторите диагностику.'))
            return
        scope = scope_override if scope_override is not None else self.backup_scope.get()
        try:
            chosen = ((self.topology.select_mibib(),) if scope == 'mibib' and self.topology
                      else self.topology.select_sbl1_pair() if scope == 'sbl1' and self.topology
                      else self.topology.select_bootconfig_pair() if scope == 'bootconfig' and self.topology
                      else self.topology.select_qsee_pair() if scope == 'qsee' and self.topology
                      else self.topology.select_devcfg_pair() if scope == 'devcfg' and self.topology
                      else self.topology.select_tme_pair() if scope == 'tme' and self.topology
                      else self.topology.select_cdt_pair() if scope == 'cdt' and self.topology
                      else (self.topology.select_appsblenv(),) if scope == 'appsblenv' and self.topology
                      else (self.topology.select_license(),) if scope == 'license' and self.topology
                      else (self.topology.select_training(),) if scope == 'training' and self.topology
                      else self.topology.select_appsbl_pair() if scope == 'appsbl' and self.topology
                      else plan.selected(scope))
        except SafetyError as exc:
            messagebox.showwarning(_t(self, 'Разделы'), _t(self, str(exc)))
            return
        total = sum(p.size for p in chosen)
        if scope == 'all':
            if not messagebox.askyesno(_t(self, 'Дополнительная нагрузка на роутер'),
                    _t(self, f'Выбрано чтение ВСЕХ {len(chosen)} разделов ({total / 1024**2:.1f} МиБ).\n'
                    'Это может занять значительное время и вызвать дополнительную нагрузку '
                    'на флеш-память. Продолжить?'), parent=self):
                return
        if scope == 'mibib':
            self._log('Выбран только mtd2 — 0:MIBIB (1 МиБ). Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'sbl1':
            self._log('Выбраны только mtd0 — 0:SBL1 и mtd1 — 0:SBL1_1 (2 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'bootconfig':
            self._log('Выбраны только mtd3 — 0:BOOTCONFIG и mtd4 — 0:BOOTCONFIG1 (1 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'qsee':
            self._log('Выбраны только mtd5 — 0:QSEE и mtd6 — 0:QSEE_1 (4 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'devcfg':
            self._log('Выбраны только mtd7 — 0:DEVCFG и mtd8 — 0:DEVCFG_1 (1 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'tme':
            self._log('Выбраны только mtd9 — 0:TME и mtd10 — 0:TME_1 (1 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'cdt':
            self._log('Выбраны только mtd11 — 0:CDT и mtd12 — 0:CDT_1 (1 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'appsblenv':
            self._log('Выбран только mtd13 — 0:APPSBLENV (0,5 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'appsbl':
            self._log('Выбраны только mtd14 — 0:APPSBL и mtd15 — 0:APPSBL_1 (2 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'training':
            self._log('Выбран только mtd16 — 0:TRAINING (0,5 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        elif scope == 'license':
            self._log('Выбран только mtd18 — 0:LICENSE (0,25 МиБ). '
                      'Карта NAND/UBI будет перепроверена перед чтением.')
        parent = filedialog.askdirectory(title='Выберите папку для резервных копий')
        if not parent:
            return
        if not messagebox.askyesno(_t(self, 'Резервное копирование — подтверждение'),
             _t(self, f'Будут прочитаны {len(chosen)} разделов ({total / 1024**2:.1f} МиБ). '
             + ('ТОЛЬКО mtd2 — MIBIB.\n\n' if scope == 'mibib' else
                'ТОЛЬКО mtd0 + mtd1 — SBL1.\n\n' if scope == 'sbl1' else
                'ТОЛЬКО mtd3 + mtd4 — BOOTCONFIG.\n\n' if scope == 'bootconfig' else
                'ТОЛЬКО mtd5 + mtd6 — QSEE.\n\n' if scope == 'qsee' else
                'ТОЛЬКО mtd7 + mtd8 — DEVCFG.\n\n' if scope == 'devcfg' else
                'ТОЛЬКО mtd9 + mtd10 — TME.\n\n' if scope == 'tme' else
                'ТОЛЬКО mtd11 + mtd12 — CDT.\n\n' if scope == 'cdt' else
                'ТОЛЬКО mtd13 — APPSBLENV.\n\n' if scope == 'appsblenv' else
                'ТОЛЬКО mtd14 + mtd15 — APPSBL.\n\n' if scope == 'appsbl' else
                'ТОЛЬКО mtd16 — TRAINING.\n\n' if scope == 'training' else
                'ТОЛЬКО mtd18 — LICENSE.\n\n' if scope == 'license' else '') +
             'Файлы могут содержать уникальные ключи устройства. '
             'Никакой записи во flash роутера не выполняется.\n\n'
             'Это логические копии, не готовые образы NAND для восстановления. '
             'Все выбранные в этом режиме разделы считаются проверенными только при совпадении '
             'SHA-256 на роутере и ПК.\n\nНачать?'), parent=self):
            return
        sess, web, ip = self.ssh, self.web, self.current_ip
        def operation():
            web.recheck()
            return backup_all(sess, Path(parent), ip, self.cancel,
               lambda x: self.q.put(('log',x)),
               lambda a,b: self.q.put(('progress',(a,b))),
               scope=scope, expected_layout=plan.layout_fingerprint,
               expected_topology=self.topology if scope in ('mibib', 'sbl1', 'bootconfig', 'qsee', 'devcfg', 'tme', 'cdt', 'appsblenv', 'appsbl', 'training', 'license') else None)
        def done(path):
            import json
            report = json.loads((path / 'manifest.json').read_text(encoding='utf-8'))
            self.backup_path = path
            self.status.set('Логическое копирование завершено')
            self._log(f'Файлы сохранены в: {path}')
            status = ('контрольные суммы на роутере совпали для всех разделов' if
                      report['all_remote_sha256_verified'] else
                      'некоторые некритические разделы имеют только локальную SHA-256')
            self._log('Проверка: ' + status + '.')
            self._log('НЕ готовые для прошивки NAND-образы (без OOB/ECC)!')
            messagebox.showinfo(_t(self, 'Копирование завершено'),
                _t(self, f'Логические копии: {path}\n\nПроверка: {status}.\n'
                'Подробности в manifest.json. Для прошивки эти файлы без '
                'проверки формата использовать нельзя.'), parent=self)
        self._job('Копирование выбранных разделов по SSH…', operation, done)

    def _export_log(self):
        path = filedialog.asksaveasfilename(title='Сохранить журнал', defaultextension='.txt',
                                            filetypes=[('Текст', '*.txt')])
        if not path:
            return
        content = self.logbox.get('1.0', 'end-1c')
        content = content.replace(str(Path.home()), '<USER_HOME>')
        if self.sn.get().strip():
            content = content.replace(self.sn.get().strip(), '<SN>')
        try:
            Path(path).write_text(content+'\n', encoding='utf-8')
            messagebox.showinfo(_t(self, 'Журнал'), _t(self, 'Журнал сохранён. Проверьте его перед публикацией.'))
        except OSError:
            messagebox.showerror(_t(self, 'Ошибка'), _t(self, 'Не удалось сохранить журнал.'))

    def _reset_host_key(self):
        if not self.web or self.current_ip != self.ip.get().strip():
            return
        if not messagebox.askyesno(_t(self, 'Важная проверка безопасности'),
             _t(self, 'Если SSH host key изменился неожиданно, это может быть подмена устройства.\n\n'
             'Сбрасывайте сохранённый отпечаток ТОЛЬКО если вы лично убедились, что это ваш BE6500.\n\nПродолжить?')):
            return
        text = simpledialog.askstring(_t(self, 'Подтверждение владельца'), _t(self, 'Введите RN02 для подтверждения:'), parent=self)
        if text != 'RN02':
            return
        web = self.web
        def op():
            web.recheck()
            HostKeyStore().forget_for_owner(web.ip)
            return True
        def done(_):
            if self.ssh:
                self.ssh.close()
            self.ssh = None
            self.ssh_ready = False
            self.ssh_persist_state = 'unknown'
            self.root_state.set('Root: вход не проверен')
            self.persist_state.set('Постоянный SSH: не проверен')
            self._log('Локальная привязка SSH host key сброшена по запросу владельца.')
            self.status.set('Доверие SSH сброшено; снова проверьте вход root')
        self._job('Повторная проверка перед сбросом доверия…',op,done)

    def _cancel(self):
        if self.busy:
            self.cancel.set()
            self._log('Запрошено прерывание. Дожидаемся безопасной остановки текущей операции.')

    def destroy(self):
        # Cancel the scheduled callback even when a synthetic GUI is destroyed
        # directly by unittest or by the bundled self-test.
        pending = getattr(self, "_poll_after", None)
        if pending is not None:
            self.after_cancel(pending)
            self._poll_after = None
        super().destroy()

    def _close(self):
        if self.busy:
            messagebox.showwarning(_t(self, 'Операция выполняется'),
                _t(self, 'Для выхода сначала нажмите «Прервать» и дождитесь завершения. '
                'Не отключайте питание роутера.'))
            return
        if self.ssh:
            self.ssh.close()
        self.destroy()


def main():
    ManagerUI().mainloop()

if __name__ == '__main__':
    main()
