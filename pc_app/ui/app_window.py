from __future__ import annotations

import ctypes
import os
import threading
import tkinter as tk
from collections import deque
from tkinter import filedialog, messagebox
import webbrowser
from pathlib import Path
from typing import Dict, Optional

import customtkinter as ctk

from pc_app.config import (
    APP_DISPLAY_NAME,
    APP_PRESETS,
    AppConfig,
    DEFAULT_BYEDPI_STRATEGY,
    get_resource_path,
    is_autostart_enabled,
    save_config,
    set_autostart_enabled,
)
from pc_app.core.proxifyre_manager import (
    install_winpkfilter_driver,
    is_admin,
    is_winpkfilter_installed,
)
from pc_app.core.service_controller import ServiceController, ServiceMode
from pc_app.logger import ProxyLogger
from pc_app.ui.tray_icon import TrayController


# Material3 Dark Palette matching Android Color.kt & Theme.kt
BG_WINDOW = "#141218"
BG_SURFACE = "#1F1D26"
BG_SURFACE_ALT = "#26232F"
BG_TOPBAR = "#33294D"
ACCENT_PRIMARY = "#6750A4"
ACCENT_HOVER = "#7B63BD"
CHIP_SELECTED_BG = "#4F378B"
CHIP_SELECTED_TEXT = "#EADDFF"
CHIP_UNSELECTED_BG = "#2B2930"
CHIP_UNSELECTED_TEXT = "#CAC4D0"
TEXT_PRIMARY = "#E6E1E5"
TEXT_SECONDARY = "#B3ACB8"
BORDER_SUBTLE = "#383442"

STATUS_RUNNING = "#00C853"
STATUS_STOPPED = "#D50000"
STATUS_WARN = "#FFB300"

LOG_BG = "#1E1E1E"
LOG_INFO = "#81C784"
LOG_WARN = "#FFD54F"
LOG_ERROR = "#E57373"
LOG_DEBUG = "#90CAF9"
LOG_TEXT = "#EEEEEE"


def _set_dark_titlebar(window: tk.Misc) -> None:
    try:
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        val = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(val), ctypes.sizeof(val)
        )
    except Exception:
        pass


class AppWindow:
    """Main desktop window replicating Android ProxyAppScreen.kt 1:1."""

    def __init__(self, config: AppConfig, controller: ServiceController) -> None:
        self.config = config
        self.controller = controller
        self._tray: Optional[TrayController] = None
        self._exiting = False
        self._strategy_expanded = False
        self._log_count = 0
        self._pending_logs: deque[str] = deque()
        self._pending_lock = threading.Lock()
        self._preset_buttons: Dict[str, ctk.CTkButton] = {}
        self._custom_chip_widgets: list[ctk.CTkButton] = []

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.root = ctk.CTk(fg_color=BG_WINDOW)
        self.root.title(f"{APP_DISPLAY_NAME} — PC")
        self.root.geometry("630x790")
        self.root.minsize(560, 680)

        icon_path = get_resource_path("icon.ico")
        if icon_path.exists():
            try:
                self.root.iconbitmap(str(icon_path))
            except Exception:
                pass

        self.root.after(50, lambda: _set_dark_titlebar(self.root))
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_to_tray)

        self._build_ui()
        self._refresh_driver_badge()
        self._refresh_status(self.controller.mode)
        self._load_initial_logs()

        ProxyLogger.subscribe(self._on_log_event)
        self.controller.add_status_listener(self._on_status_changed)
        self.root.after(150, self._flush_log_queue)

    def attach_tray(self, tray: TrayController) -> None:
        self._tray = tray

    def run(self) -> None:
        self.root.mainloop()

    def show_window(self) -> None:
        self.root.after(0, self._restore_window)

    def _restore_window(self) -> None:
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.focus_force()

    def exit_app(self) -> None:
        self.root.after(0, self._perform_exit)

    def _on_close_to_tray(self) -> None:
        if self._tray is not None and not self._exiting:
            self.root.withdraw()
        else:
            self._perform_exit()

    def _perform_exit(self) -> None:
        if self._exiting:
            return
        self._exiting = True
        ProxyLogger.unsubscribe(self._on_log_event)
        self.controller.stop()
        if self._tray is not None:
            self._tray.stop()
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _build_ui(self) -> None:
        # Top App Bar
        topbar = ctk.CTkFrame(self.root, fg_color=BG_TOPBAR, corner_radius=0, height=54)
        topbar.pack(fill="x", side="top")
        topbar.pack_propagate(False)

        title_lbl = ctk.CTkLabel(
            topbar,
            text=f"🛡  {APP_DISPLAY_NAME}",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color="#EADDFF",
        )
        title_lbl.pack(side="left", padx=16)

        right_pills = ctk.CTkFrame(topbar, fg_color="transparent")
        right_pills.pack(side="right", padx=12)

        admin_text = "Admin" if is_admin() else "User mode"
        admin_color = "#2E7D32" if is_admin() else "#5C4D26"
        self._admin_pill = ctk.CTkLabel(
            right_pills,
            text=admin_text,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color=admin_color,
            text_color="#FFFFFF",
            corner_radius=8,
            padx=8,
            pady=3,
        )
        self._admin_pill.pack(side="right", padx=(6, 0))

        self._driver_btn = ctk.CTkButton(
            right_pills,
            text="WinpkFilter: ...",
            height=26,
            corner_radius=8,
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._on_driver_pill_click,
        )
        self._driver_btn.pack(side="right")

        # Main scrollable/packed container
        body = ctk.CTkFrame(self.root, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=14, pady=12)

        # 1. Status Card
        status_card = ctk.CTkFrame(
            body, fg_color=BG_SURFACE_ALT, corner_radius=12, border_width=1, border_color=BORDER_SUBTLE
        )
        status_card.pack(fill="x", pady=(0, 10))

        status_inner = ctk.CTkFrame(status_card, fg_color="transparent")
        status_inner.pack(fill="x", padx=14, pady=12)

        status_top = ctk.CTkFrame(status_inner, fg_color="transparent")
        status_top.pack(fill="x")

        self._status_dot = ctk.CTkLabel(
            status_top, text="●", font=ctk.CTkFont(size=20), text_color=STATUS_STOPPED, width=22
        )
        self._status_dot.pack(side="left", anchor="n", padx=(0, 8))

        status_text_col = ctk.CTkFrame(status_top, fg_color="transparent")
        status_text_col.pack(side="left", fill="x", expand=True)

        self._status_title = ctk.CTkLabel(
            status_text_col,
            text="Защита остановлена",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        )
        self._status_title.pack(fill="x")

        self._status_sub = ctk.CTkLabel(
            status_text_col,
            text="Нажмите «Включить VPN» для Per-App обхода или «Только SOCKS5»",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self._status_sub.pack(fill="x")

        badges_row = ctk.CTkFrame(status_inner, fg_color="transparent")
        badges_row.pack(fill="x", pady=(10, 0))
        badges_row.columnconfigure((0, 1, 2), weight=1)

        self._badge_tg = self._create_engine_badge(badges_row, "Telegram WS", 0)
        self._badge_bye = self._create_engine_badge(badges_row, "ByeDPI", 1)
        self._badge_perapp = self._create_engine_badge(badges_row, "Per-App Routing", 2)

        # 2. Per-App Routing Card
        apps_card = ctk.CTkFrame(
            body, fg_color=BG_SURFACE, corner_radius=12, border_width=1, border_color=BORDER_SUBTLE
        )
        apps_card.pack(fill="x", pady=(0, 10))

        apps_inner = ctk.CTkFrame(apps_card, fg_color="transparent")
        apps_inner.pack(fill="x", padx=12, pady=10)

        ctk.CTkLabel(
            apps_inner,
            text="Приложения для обхода (Per-App Routing):",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#D0BCFF",
            anchor="w",
        ).pack(fill="x")

        ctk.CTkLabel(
            apps_inner,
            text="Банки, Госуслуги и весь остальной трафик ПК идут напрямую мимо обхода!",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", pady=(2, 8))

        # Preset chips grid (4 columns x 2 rows) + custom row
        chips_grid = ctk.CTkFrame(apps_inner, fg_color="transparent")
        chips_grid.pack(fill="x")
        for col in range(4):
            chips_grid.columnconfigure(col, weight=1)

        for idx, preset_name in enumerate(APP_PRESETS.keys()):
            r, c = divmod(idx, 4)
            btn = ctk.CTkButton(
                chips_grid,
                text=preset_name,
                height=30,
                corner_radius=8,
                font=ctk.CTkFont(size=12),
                command=lambda p=preset_name: self._toggle_preset(p),
            )
            btn.grid(row=r, column=c, padx=3, pady=3, sticky="ew")
            self._preset_buttons[preset_name] = btn

        self._custom_row = ctk.CTkFrame(apps_inner, fg_color="transparent")
        self._custom_row.pack(fill="x", pady=(6, 0))

        self._add_exe_btn = ctk.CTkButton(
            self._custom_row,
            text="+ Добавить .exe",
            height=28,
            width=120,
            corner_radius=8,
            fg_color=CHIP_UNSELECTED_BG,
            hover_color="#3A3644",
            border_width=1,
            border_color=BORDER_SUBTLE,
            font=ctk.CTkFont(size=11),
            command=self._on_add_custom_exe,
        )
        self._add_exe_btn.pack(side="left", padx=(0, 6))

        switches_row = ctk.CTkFrame(apps_inner, fg_color="transparent")
        switches_row.pack(fill="x", pady=(8, 0))

        self._bypass_ru_var = tk.BooleanVar(value=self.config.bypass_ru)
        ctk.CTkSwitch(
            switches_row,
            text="Обходить .ru и банки напрямую",
            variable=self._bypass_ru_var,
            font=ctk.CTkFont(size=12),
            progress_color=ACCENT_PRIMARY,
            command=self._on_switches_changed,
        ).pack(side="left", padx=(0, 16))

        self._proxy_dns_var = tk.BooleanVar(value=self.config.proxy_dns)
        ctk.CTkSwitch(
            switches_row,
            text="Защита DNS (DoH)",
            variable=self._proxy_dns_var,
            font=ctk.CTkFont(size=12),
            progress_color=ACCENT_PRIMARY,
            command=self._on_switches_changed,
        ).pack(side="left", padx=(0, 16))

        self._autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        ctk.CTkSwitch(
            switches_row,
            text="Автозапуск",
            variable=self._autostart_var,
            font=ctk.CTkFont(size=12),
            progress_color=ACCENT_PRIMARY,
            command=self._on_autostart_toggled,
        ).pack(side="left")

        self._render_app_chips()

        # 3. ByeDPI Strategy Card (collapsible)
        strategy_card = ctk.CTkFrame(
            body, fg_color=BG_SURFACE, corner_radius=12, border_width=1, border_color=BORDER_SUBTLE
        )
        strategy_card.pack(fill="x", pady=(0, 10))

        strategy_inner = ctk.CTkFrame(strategy_card, fg_color="transparent")
        strategy_inner.pack(fill="x", padx=12, pady=10)

        strat_hdr = ctk.CTkFrame(strategy_inner, fg_color="transparent")
        strat_hdr.pack(fill="x")

        strat_left = ctk.CTkFrame(strat_hdr, fg_color="transparent")
        strat_left.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            strat_left,
            text="Параметры обхода ByeDPI:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#D0BCFF",
            anchor="w",
        ).pack(fill="x")

        self._strat_hint = ctk.CTkLabel(
            strat_left,
            text="Нажмите «Изменить» для редактирования",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self._strat_hint.pack(fill="x")

        self._strat_toggle_btn = ctk.CTkButton(
            strat_hdr,
            text="Изменить",
            width=96,
            height=30,
            corner_radius=8,
            fg_color="transparent",
            border_width=1,
            border_color=BORDER_SUBTLE,
            hover_color="#2E2B38",
            font=ctk.CTkFont(size=12),
            command=self._toggle_strategy_editor,
        )
        self._strat_toggle_btn.pack(side="right")

        self._strat_editor_frame = ctk.CTkFrame(strategy_inner, fg_color="transparent")
        self._strat_textbox = ctk.CTkTextbox(
            self._strat_editor_frame,
            height=64,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color=LOG_BG,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        self._strat_textbox.pack(fill="x", pady=(8, 6))
        self._strat_textbox.insert("1.0", self.config.byedpi_strategy)
        self._strat_textbox.bind("<KeyRelease>", self._on_strategy_edited)

        strat_actions = ctk.CTkFrame(self._strat_editor_frame, fg_color="transparent")
        strat_actions.pack(fill="x")
        ctk.CTkButton(
            strat_actions,
            text="По умолчанию",
            width=120,
            height=28,
            fg_color="transparent",
            border_width=1,
            border_color=BORDER_SUBTLE,
            hover_color="#2E2B38",
            font=ctk.CTkFont(size=11),
            command=self._reset_strategy,
        ).pack(side="right")

        # 4. Master Control Buttons
        controls_frame = ctk.CTkFrame(body, fg_color="transparent")
        controls_frame.pack(fill="x", pady=(0, 8))

        btn_row = ctk.CTkFrame(controls_frame, fg_color="transparent")
        btn_row.pack(fill="x")
        btn_row.columnconfigure(0, weight=13)
        btn_row.columnconfigure(1, weight=10)
        btn_row.columnconfigure(2, weight=9)

        self._vpn_btn = ctk.CTkButton(
            btn_row,
            text="▶  Включить VPN",
            height=40,
            corner_radius=10,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=ACCENT_PRIMARY,
            hover_color=ACCENT_HOVER,
            command=self._on_vpn_button_click,
        )
        self._vpn_btn.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        self._socks_btn = ctk.CTkButton(
            btn_row,
            text="Только SOCKS5",
            height=40,
            corner_radius=10,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=BG_SURFACE_ALT,
            hover_color="#332F3E",
            border_width=1,
            border_color=BORDER_SUBTLE,
            command=self._on_socks_button_click,
        )
        self._socks_btn.grid(row=0, column=1, padx=(0, 6), sticky="ew")

        self._tg_btn = ctk.CTkButton(
            btn_row,
            text="✈  В Telegram",
            height=40,
            corner_radius=10,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="transparent",
            hover_color="#2A2734",
            border_width=1,
            border_color=BORDER_SUBTLE,
            command=self._on_open_telegram,
        )
        self._tg_btn.grid(row=0, column=2, sticky="ew")

        sys_proxy_row = ctk.CTkFrame(controls_frame, fg_color="transparent")
        sys_proxy_row.pack(fill="x", pady=(6, 0))
        self._sys_proxy_var = tk.BooleanVar(value=self.config.system_proxy_in_socks_mode)
        ctk.CTkCheckBox(
            sys_proxy_row,
            text="Назначать системный SOCKS5-прокси Windows в режиме «Только SOCKS5»",
            variable=self._sys_proxy_var,
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SECONDARY,
            checkbox_width=16,
            checkbox_height=16,
            command=self._on_switches_changed,
        ).pack(side="left")

        # 5. Real-Time Log Console
        log_hdr = ctk.CTkFrame(body, fg_color="transparent")
        log_hdr.pack(fill="x", pady=(2, 4))

        self._log_header_lbl = ctk.CTkLabel(
            log_hdr,
            text="Логи в реальном времени (0)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=TEXT_PRIMARY,
        )
        self._log_header_lbl.pack(side="left")

        ctk.CTkButton(
            log_hdr,
            text="Очистить",
            width=76,
            height=26,
            fg_color="transparent",
            hover_color="#2B2930",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SECONDARY,
            command=lambda: ProxyLogger.clear(),
        ).pack(side="right")

        ctk.CTkButton(
            log_hdr,
            text="Копировать",
            width=84,
            height=26,
            fg_color="transparent",
            hover_color="#2B2930",
            font=ctk.CTkFont(size=11),
            text_color="#D0BCFF",
            command=self._copy_logs,
        ).pack(side="right", padx=(0, 4))

        log_box_frame = ctk.CTkFrame(
            body, fg_color=LOG_BG, corner_radius=8, border_width=1, border_color=BORDER_SUBTLE
        )
        log_box_frame.pack(fill="both", expand=True)

        self._log_text = tk.Text(
            log_box_frame,
            bg=LOG_BG,
            fg=LOG_TEXT,
            insertbackground=LOG_TEXT,
            relief="flat",
            borderwidth=0,
            font=("Consolas", 9),
            wrap="word",
            state="disabled",
            padx=8,
            pady=6,
        )
        scrollbar = ctk.CTkScrollbar(log_box_frame, command=self._log_text.yview)
        self._log_text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y", padx=(0, 2), pady=2)
        self._log_text.pack(side="left", fill="both", expand=True, padx=2, pady=2)

        self._log_text.tag_config("I", foreground=LOG_INFO)
        self._log_text.tag_config("W", foreground=LOG_WARN)
        self._log_text.tag_config("E", foreground=LOG_ERROR)
        self._log_text.tag_config("D", foreground=LOG_DEBUG)
        self._log_text.tag_config("DEFAULT", foreground=LOG_TEXT)

    def _create_engine_badge(self, parent: ctk.CTkFrame, name: str, col: int) -> dict:
        frame = ctk.CTkFrame(parent, fg_color="#2A2831", corner_radius=6, height=26)
        frame.grid(row=0, column=col, padx=3, sticky="ew")
        frame.pack_propagate(False)
        inner = ctk.CTkFrame(frame, fg_color="transparent")
        inner.pack(expand=True)
        dot = ctk.CTkLabel(inner, text="●", font=ctk.CTkFont(size=10), text_color="#888888")
        dot.pack(side="left", padx=(0, 4))
        lbl = ctk.CTkLabel(
            inner, text=name, font=ctk.CTkFont(size=11, weight="bold"), text_color="#888888"
        )
        lbl.pack(side="left")
        return {"frame": frame, "dot": dot, "lbl": lbl}

    def _set_badge_state(self, badge: dict, active: bool) -> None:
        if active:
            badge["frame"].configure(fg_color="#123821")
            badge["dot"].configure(text_color=STATUS_RUNNING)
            badge["lbl"].configure(text_color=STATUS_RUNNING)
        else:
            badge["frame"].configure(fg_color="#2A2831")
            badge["dot"].configure(text_color="#888888")
            badge["lbl"].configure(text_color="#888888")

    def _render_app_chips(self) -> None:
        selected = set(self.config.selected_presets)
        for name, btn in self._preset_buttons.items():
            is_sel = name in selected
            btn.configure(
                text=f"✓ {name}" if is_sel else name,
                fg_color=CHIP_SELECTED_BG if is_sel else CHIP_UNSELECTED_BG,
                hover_color="#5F43A3" if is_sel else "#383540",
                text_color=CHIP_SELECTED_TEXT if is_sel else CHIP_UNSELECTED_TEXT,
            )

        for w in self._custom_chip_widgets:
            w.destroy()
        self._custom_chip_widgets.clear()

        for app in self.config.custom_apps:
            chip = ctk.CTkButton(
                self._custom_row,
                text=f"✓ {app}  ×",
                height=28,
                corner_radius=8,
                fg_color=CHIP_SELECTED_BG,
                hover_color="#6A2932",
                text_color=CHIP_SELECTED_TEXT,
                font=ctk.CTkFont(size=11),
                command=lambda a=app: self._remove_custom_app(a),
            )
            chip.pack(side="left", padx=(0, 6))
            self._custom_chip_widgets.append(chip)

    def _toggle_preset(self, preset_name: str) -> None:
        if preset_name in self.config.selected_presets:
            self.config.selected_presets.remove(preset_name)
        else:
            self.config.selected_presets.append(preset_name)
        save_config(self.config)
        self.controller.update_config(self.config)
        self._render_app_chips()

    def _on_add_custom_exe(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите .exe файл приложения",
            filetypes=[("Исполняемые файлы", "*.exe"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        stem = Path(path).stem
        if stem and stem not in self.config.custom_apps:
            self.config.custom_apps.append(stem)
            save_config(self.config)
            self.controller.update_config(self.config)
            self._render_app_chips()

    def _remove_custom_app(self, app_name: str) -> None:
        if app_name in self.config.custom_apps:
            self.config.custom_apps.remove(app_name)
            save_config(self.config)
            self.controller.update_config(self.config)
            self._render_app_chips()

    def _on_switches_changed(self) -> None:
        self.config.bypass_ru = bool(self._bypass_ru_var.get())
        self.config.proxy_dns = bool(self._proxy_dns_var.get())
        self.config.system_proxy_in_socks_mode = bool(self._sys_proxy_var.get())
        save_config(self.config)
        self.controller.update_config(self.config)

    def _on_autostart_toggled(self) -> None:
        desired = bool(self._autostart_var.get())
        ok = set_autostart_enabled(desired)
        if not ok:
            self._autostart_var.set(is_autostart_enabled())
            ProxyLogger.w("Не удалось изменить параметр автозапуска в реестре Windows")
        else:
            ProxyLogger.i(
                "Автозапуск с Windows включён" if desired else "Автозапуск с Windows отключён"
            )

    def _toggle_strategy_editor(self) -> None:
        self._strategy_expanded = not self._strategy_expanded
        if self._strategy_expanded:
            self._strat_editor_frame.pack(fill="x")
            self._strat_toggle_btn.configure(text="Скрыть")
            self._strat_hint.configure(text="Нажмите «Скрыть» для компактного вида")
        else:
            self._strat_editor_frame.pack_forget()
            self._strat_toggle_btn.configure(text="Изменить")
            self._strat_hint.configure(text="Нажмите «Изменить» для редактирования")

    def _on_strategy_edited(self, _event=None) -> None:
        txt = self._strat_textbox.get("1.0", "end").strip()
        if txt != self.config.byedpi_strategy:
            self.config.byedpi_strategy = txt
            save_config(self.config)
            self.controller.update_config(self.config)

    def _reset_strategy(self) -> None:
        self.config.byedpi_strategy = DEFAULT_BYEDPI_STRATEGY
        self._strat_textbox.delete("1.0", "end")
        self._strat_textbox.insert("1.0", DEFAULT_BYEDPI_STRATEGY)
        save_config(self.config)
        self.controller.update_config(self.config)

    def _refresh_driver_badge(self) -> None:
        installed = is_winpkfilter_installed()
        if installed:
            self._driver_btn.configure(
                text="WinpkFilter: OK",
                fg_color="#1B5E20",
                hover_color="#25752B",
                text_color="#FFFFFF",
            )
        else:
            self._driver_btn.configure(
                text="Установить драйвер",
                fg_color="#8E4E00",
                hover_color="#A85D00",
                text_color="#FFFFFF",
            )

    def _on_driver_pill_click(self) -> None:
        if is_winpkfilter_installed():
            messagebox.showinfo(
                APP_DISPLAY_NAME,
                "Драйвер Windows Packet Filter (ndisrd) уже установлен и готов к Per-App маршрутизации.",
            )
            return
        self._prompt_install_driver()

    def _prompt_install_driver(self) -> None:
        dlg = ctk.CTkToplevel(self.root)
        dlg.title("Требуется драйвер WinpkFilter")
        dlg.geometry("450x220")
        dlg.resizable(False, False)
        dlg.configure(fg_color=BG_SURFACE)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.after(30, lambda: _set_dark_titlebar(dlg))

        frame = ctk.CTkFrame(dlg, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=18, pady=16)

        ctk.CTkLabel(
            frame,
            text="Для режима Per-App VPN нужен драйвер Windows Packet Filter",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            wraplength=410,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            frame,
            text=(
                "Драйвер позволяет перехватывать трафик только выбранных программ "
                "(Telegram, Discord, браузеры), оставляя банки и всё остальное напрямую.\n"
                "Без драйвера вы можете сразу пользоваться режимом «Только SOCKS5»."
            ),
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
            wraplength=410,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 16))

        status_lbl = ctk.CTkLabel(
            frame, text="", font=ctk.CTkFont(size=11), text_color=STATUS_WARN
        )
        status_lbl.pack(fill="x", pady=(0, 6))

        btns = ctk.CTkFrame(frame, fg_color="transparent")
        btns.pack(fill="x")

        def do_install() -> None:
            btn_install.configure(state="disabled")
            status_lbl.configure(text="Установка драйвера (может появиться запрос UAC)...")

            def worker() -> None:
                ok, msg = install_winpkfilter_driver()

                def done() -> None:
                    self._refresh_driver_badge()
                    if ok:
                        dlg.destroy()
                        self._start_vpn_async()
                    else:
                        btn_install.configure(state="normal")
                        status_lbl.configure(text=msg, text_color=LOG_ERROR)

                self.root.after(0, done)

            threading.Thread(target=worker, daemon=True).start()

        def use_socks() -> None:
            dlg.destroy()
            self._start_socks_async()

        btn_install = ctk.CTkButton(
            btns,
            text="Установить драйвер",
            height=34,
            fg_color=ACCENT_PRIMARY,
            hover_color=ACCENT_HOVER,
            command=do_install,
        )
        btn_install.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btns,
            text="Только SOCKS5",
            height=34,
            fg_color=BG_SURFACE_ALT,
            hover_color="#383442",
            command=use_socks,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btns,
            text="Отмена",
            width=80,
            height=34,
            fg_color="transparent",
            border_width=1,
            border_color=BORDER_SUBTLE,
            command=dlg.destroy,
        ).pack(side="right")

    def toggle_vpn_threadsafe(self) -> None:
        self.root.after(0, self._on_vpn_button_click)

    def toggle_socks_threadsafe(self) -> None:
        self.root.after(0, self._on_socks_button_click)

    def _on_vpn_button_click(self) -> None:
        if self.controller.mode == ServiceMode.VPN:
            threading.Thread(target=self.controller.stop, daemon=True).start()
        else:
            if not is_winpkfilter_installed():
                self._prompt_install_driver()
                return
            self._start_vpn_async()

    def _start_vpn_async(self) -> None:
        self._vpn_btn.configure(state="disabled")

        def worker() -> None:
            ok, err = self.controller.start_vpn()

            def done() -> None:
                self._vpn_btn.configure(state="normal")
                self._refresh_driver_badge()
                if not ok:
                    if err == "DRIVER_MISSING":
                        self._prompt_install_driver()
                    elif err:
                        messagebox.showerror(APP_DISPLAY_NAME, err)

            self.root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_socks_button_click(self) -> None:
        if self.controller.mode == ServiceMode.SOCKS_ONLY:
            threading.Thread(target=self.controller.stop, daemon=True).start()
        else:
            self._start_socks_async()

    def _start_socks_async(self) -> None:
        self._socks_btn.configure(state="disabled")

        def worker() -> None:
            ok, err = self.controller.start_socks_only()

            def done() -> None:
                self._socks_btn.configure(state="normal")
                if not ok and err:
                    messagebox.showerror(APP_DISPLAY_NAME, err)

            self.root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_open_telegram(self) -> None:
        if self.controller.mode == ServiceMode.VPN:
            candidates = [
                Path(os.environ.get("APPDATA", "")) / "Telegram Desktop" / "Telegram.exe",
                Path(os.environ.get("LOCALAPPDATA", "")) / "Telegram Desktop" / "Telegram.exe",
            ]
            for exe in candidates:
                if exe.is_file():
                    try:
                        os.startfile(str(exe))  # type: ignore[attr-defined]
                        return
                    except Exception:
                        break

        url = f"tg://socks?server=127.0.0.1&port={self.config.socks_port}"
        try:
            os.startfile(url)  # type: ignore[attr-defined]
        except Exception:
            try:
                webbrowser.open(url)
            except Exception as exc:
                messagebox.showwarning(APP_DISPLAY_NAME, f"Не удалось открыть Telegram: {exc}")

    def _on_status_changed(self, mode: ServiceMode) -> None:
        if self._tray is not None:
            self._tray.update_mode(mode)
        if not self._exiting:
            self.root.after(0, lambda: self._refresh_status(mode))

    def _refresh_status(self, mode: ServiceMode) -> None:
        is_vpn = mode == ServiceMode.VPN
        is_socks = mode == ServiceMode.SOCKS_ONLY
        is_any = is_vpn or is_socks

        self._status_dot.configure(text_color=STATUS_RUNNING if is_any else STATUS_STOPPED)
        if is_vpn:
            self._status_title.configure(text="Обход активен (Per-App + ByeDPI + TgWS)")
            self._status_sub.configure(
                text=f"Выбранные приложения -> ProxiFyre -> SOCKS5 (:{self.config.socks_port}) -> WS / ByeDPI"
            )
        elif is_socks:
            self._status_title.configure(text="SOCKS5 прокси активен")
            self._status_sub.configure(
                text=f"Локальный SOCKS5 на 127.0.0.1:{self.config.socks_port} (без Per-App перехвата)"
            )
        else:
            self._status_title.configure(text="Защита остановлена")
            self._status_sub.configure(
                text=f"Готов к запуску Per-App VPN или локального SOCKS5 на 127.0.0.1:{self.config.socks_port}"
            )

        self._set_badge_state(self._badge_tg, is_any)
        self._set_badge_state(self._badge_bye, is_any)
        self._set_badge_state(self._badge_perapp, is_vpn)

        if is_vpn:
            self._vpn_btn.configure(
                text="■  Остановить VPN", fg_color="#B3261E", hover_color="#8C1D18"
            )
        else:
            self._vpn_btn.configure(
                text="▶  Включить VPN", fg_color=ACCENT_PRIMARY, hover_color=ACCENT_HOVER
            )

        if is_socks:
            self._socks_btn.configure(
                text="■  Стоп SOCKS5", fg_color="#B3261E", hover_color="#8C1D18"
            )
        else:
            self._socks_btn.configure(
                text="Только SOCKS5", fg_color=BG_SURFACE_ALT, hover_color="#332F3E"
            )

    def _load_initial_logs(self) -> None:
        for entry in ProxyLogger.get_logs():
            self._append_log_line(entry)

    def _on_log_event(self, entry: str) -> None:
        if self._exiting:
            return
        with self._pending_lock:
            if entry == "__CLEAR__":
                self._pending_logs.clear()
            self._pending_logs.append(entry)

    def _flush_log_queue(self) -> None:
        if self._exiting:
            return
        batch: list[str] = []
        with self._pending_lock:
            while self._pending_logs:
                batch.append(self._pending_logs.popleft())

        if batch:
            self._log_text.configure(state="normal")
            for entry in batch:
                if entry == "__CLEAR__":
                    self._log_text.delete("1.0", "end")
                    self._log_count = 0
                    continue
                if " [E] " in entry:
                    tag = "E"
                elif " [W] " in entry:
                    tag = "W"
                elif " [D] " in entry:
                    tag = "D"
                elif " [I] " in entry:
                    tag = "I"
                else:
                    tag = "DEFAULT"
                self._log_text.insert("end", entry + "\n", tag)
                self._log_count += 1
            if self._log_count > 1000:
                excess = self._log_count - 1000
                self._log_text.delete("1.0", f"{excess + 1}.0")
                self._log_count = 1000
            self._log_text.see("end")
            self._log_text.configure(state="disabled")
            self._log_header_lbl.configure(text=f"Логи в реальном времени ({self._log_count})")

        try:
            self.root.after(150, self._flush_log_queue)
        except Exception:
            pass

    def _append_log_line(self, entry: str) -> None:
        if " [E] " in entry:
            tag = "E"
        elif " [W] " in entry:
            tag = "W"
        elif " [D] " in entry:
            tag = "D"
        elif " [I] " in entry:
            tag = "I"
        else:
            tag = "DEFAULT"

        self._log_text.configure(state="normal")
        self._log_text.insert("end", entry + "\n", tag)
        self._log_count += 1
        if self._log_count > 1000:
            self._log_text.delete("1.0", "2.0")
            self._log_count = 1000
        self._log_text.see("end")
        self._log_text.configure(state="disabled")
        self._log_header_lbl.configure(text=f"Логи в реальном времени ({self._log_count})")

    def _clear_log_widget(self) -> None:
        self._log_text.configure(state="normal")
        self._log_text.delete("1.0", "end")
        self._log_text.configure(state="disabled")
        self._log_count = 0
        self._log_header_lbl.configure(text="Логи в реальном времени (0)")

    def _copy_logs(self) -> None:
        text = "\n".join(ProxyLogger.get_logs())
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        ProxyLogger.i("Логи скопированы в буфер обмена")
