"""Main application window with sidebar navigation, live i18n, and update notifications."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..core.i18n import SUPPORTED_LANGUAGES, is_rtl, set_language, tr
from ..core.shell_menu import (
    install_shell_menu,
    is_shell_menu_installed,
    remove_shell_menu,
)
from ..core.updater import (
    UpdateApplyResult,
    UpdateInfo,
    load_auto_update_pref,
    load_theme_pref,
    save_auto_update_pref,
    save_theme_pref,
)
from .tabs.calculator_tab import CalculatorTab
from .tabs.codec_tab import CodecTab
from .tabs.duplicates_tab import DuplicatesTab
from .tabs.identifier_tab import IdentifierTab
from .tabs.password_tab import PasswordTab
from .tabs.search_tab import SearchTab
from .theme import THEME_MODES, apply_app_theme
from .workers import UpdateCheckWorker, UpdateInstallWorker, start_worker


class MainWindow(QMainWindow):
    """Primary window hosting all four Hash Finder tools."""

    def __init__(
        self,
        initial_path: Path | None = None,
        enable_startup_update_check: bool = True,
    ) -> None:
        super().__init__()
        self.setWindowTitle(__app_name__)
        self.resize(1120, 740)
        self.setMinimumSize(900, 600)

        self._update_thread = None
        self._update_worker = None
        self._update_install_thread = None
        self._update_install_worker = None
        self._latest_update_info: UpdateInfo | None = None
        self._manual_update_check = False
        self._theme_mode = load_theme_pref(default="system")

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(242)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(14, 18, 14, 14)
        side_layout.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        icon_lbl = QLabel()
        app_inst = QApplication.instance()
        if isinstance(app_inst, QApplication) and not app_inst.windowIcon().isNull():
            icon_lbl.setPixmap(app_inst.windowIcon().pixmap(28, 28))
            brand_row.addWidget(icon_lbl)
        brand_col = QVBoxLayout()
        brand_col.setSpacing(1)
        self.title_label = QLabel()
        self.title_label.setObjectName("AppTitle")
        self.subtitle_label = QLabel()
        self.subtitle_label.setObjectName("AppSubtitle")
        brand_col.addWidget(self.title_label)
        brand_col.addWidget(self.subtitle_label)
        brand_row.addLayout(brand_col, 1)
        side_layout.addLayout(brand_row)
        side_layout.addSpacing(14)

        self.stack = QStackedWidget()
        self.calculator_tab = CalculatorTab(self._set_status)
        self.search_tab = SearchTab(self._set_status)
        self.duplicates_tab = DuplicatesTab(self._set_status)
        self.identifier_tab = IdentifierTab(self._set_status)
        self.codec_tab = CodecTab(self._set_status)
        self.codec_tab.send_to_hash_requested.connect(self._send_text_to_calculator)
        self.password_tab = PasswordTab(self._set_status)
        self.password_tab.send_to_hash_requested.connect(self._send_text_to_calculator)

        self._tabs = [
            ("nav.calculator", self.calculator_tab),
            ("nav.search", self.search_tab),
            ("nav.duplicates", self.duplicates_tab),
            ("nav.identifier", self.identifier_tab),
            ("nav.codec", self.codec_tab),
            ("nav.passwords", self.password_tab),
        ]

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self._nav_buttons: list[QPushButton] = []

        for idx, (_key, widget) in enumerate(self._tabs):
            self.stack.addWidget(widget)
            btn = QPushButton()
            btn.setCheckable(True)
            btn.setProperty("class", "NavButton")
            btn.clicked.connect(lambda _checked=False, i=idx: self.switch_tab(i))
            self.nav_group.addButton(btn, idx)
            self._nav_buttons.append(btn)
            side_layout.addWidget(btn)

        side_layout.addStretch()

        self.auto_update_cb = QCheckBox()
        self.auto_update_cb.setChecked(load_auto_update_pref(default=True))
        self.auto_update_cb.toggled.connect(self._on_auto_update_toggled)
        side_layout.addWidget(self.auto_update_cb)

        self.check_update_btn = QPushButton()
        self.check_update_btn.clicked.connect(lambda: self.check_updates_async(manual=True))
        side_layout.addWidget(self.check_update_btn)

        self.shell_menu_btn = QPushButton()
        self.shell_menu_btn.clicked.connect(self._toggle_shell_menu)
        side_layout.addWidget(self.shell_menu_btn)

        side_layout.addSpacing(4)
        self.theme_label = QLabel()
        self.theme_label.setObjectName("AppSubtitle")
        side_layout.addWidget(self.theme_label)

        self.theme_combo = QComboBox()
        for mode in THEME_MODES:
            self.theme_combo.addItem("", mode)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        side_layout.addWidget(self.theme_combo)

        side_layout.addSpacing(4)
        self.lang_label = QLabel()
        self.lang_label.setObjectName("AppSubtitle")
        side_layout.addWidget(self.lang_label)

        self.lang_combo = QComboBox()
        for code, native_name, _rtl in SUPPORTED_LANGUAGES:
            self.lang_combo.addItem(native_name, code)
        self.lang_combo.currentIndexChanged.connect(self._on_language_changed)
        side_layout.addWidget(self.lang_combo)

        side_layout.addSpacing(4)
        self.version_lbl = QLabel(f"v{__version__} • PySide6")
        self.version_lbl.setObjectName("AppSubtitle")
        side_layout.addWidget(self.version_lbl)

        # Right content area with non-blocking update banner above the stack
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        self.update_banner = QFrame()
        self.update_banner.setObjectName("UpdateBanner")
        self.update_banner.setVisible(False)
        banner_layout = QHBoxLayout(self.update_banner)
        banner_layout.setContentsMargins(16, 8, 16, 8)
        banner_layout.setSpacing(10)

        self.update_banner_label = QLabel()
        self.update_banner_label.setObjectName("UpdateBannerLabel")
        banner_layout.addWidget(self.update_banner_label, 1)

        self.update_progress_bar = QProgressBar()
        self.update_progress_bar.setFixedWidth(180)
        self.update_progress_bar.setTextVisible(False)
        self.update_progress_bar.setVisible(False)
        banner_layout.addWidget(self.update_progress_bar)

        self.update_download_btn = QPushButton()
        self.update_download_btn.setObjectName("PrimaryButton")
        self.update_download_btn.clicked.connect(self._start_in_app_update)
        banner_layout.addWidget(self.update_download_btn)

        self.update_dismiss_btn = QPushButton()
        self.update_dismiss_btn.clicked.connect(self.update_banner.hide)
        banner_layout.addWidget(self.update_dismiss_btn)

        right_layout.addWidget(self.update_banner)
        right_layout.addWidget(self.stack, 1)

        outer.addWidget(sidebar)
        outer.addWidget(right_panel, 1)

        self.retranslate_ui()
        self.apply_theme(self._theme_mode, persist=False)
        app = QApplication.instance()
        if app is not None and app.styleHints() is not None:
            app.styleHints().colorSchemeChanged.connect(self._on_os_color_scheme_changed)
        self.switch_tab(0)

        if initial_path is not None:
            self._apply_initial_path(initial_path)

        if (
            enable_startup_update_check
            and self.auto_update_cb.isChecked()
            and os.environ.get("QT_QPA_PLATFORM") != "offscreen"
            and os.environ.get("HASH_FINDER_NO_UPDATE_CHECK") != "1"
        ):
            QTimer.singleShot(800, lambda: self.check_updates_async(manual=False))

    def _on_auto_update_toggled(self, checked: bool) -> None:
        save_auto_update_pref(checked)

    def _refresh_shell_menu_btn(self) -> None:
        installed = is_shell_menu_installed()
        self.shell_menu_btn.setText(tr("menu.remove" if installed else "menu.add"))

    def _toggle_shell_menu(self) -> None:
        try:
            if is_shell_menu_installed():
                res = remove_shell_menu()
            else:
                res = install_shell_menu()
        except Exception as exc:
            QMessageBox.warning(self, tr("app.title"), str(exc))
            return
        self._refresh_shell_menu_btn()
        self._set_status(res.message)

    def check_updates_async(self, manual: bool = False) -> None:
        """Start a non-blocking GitHub Releases check in a background thread."""
        if self._update_worker is not None:
            return
        self._manual_update_check = manual
        if manual:
            self.check_update_btn.setEnabled(False)
            self._set_status(tr("update.checking"))

        worker = UpdateCheckWorker(__version__)
        self._update_thread, self._update_worker = start_worker(
            self,
            worker,
            on_finished=self._on_update_finished,
            on_error=self._on_update_error,
        )

    def _on_update_finished(self, info: UpdateInfo) -> None:
        manual = self._manual_update_check
        self._update_worker = None
        self._update_thread = None
        self.check_update_btn.setEnabled(True)
        self.show_update_info(info, manual=manual)

    def _on_update_error(self, message: str) -> None:
        manual = self._manual_update_check
        self._update_worker = None
        self._update_thread = None
        self.check_update_btn.setEnabled(True)
        if manual:
            self._set_status(tr("update.failed", error=message))

    def show_update_info(self, info: UpdateInfo, manual: bool = False) -> None:
        """Display the update banner if a newer version exists."""
        self._latest_update_info = info
        if info.error:
            if manual:
                self._set_status(tr("update.failed", error=info.error))
            return

        if info.update_available:
            self.update_banner_label.setText(
                tr("update.available", latest=info.latest_version, current=info.current_version)
            )
            self.update_download_btn.setVisible(True)
            self.update_download_btn.setEnabled(True)
            self.update_progress_bar.setVisible(False)
            self.update_banner.setVisible(True)
            self._set_status(
                tr("update.available", latest=info.latest_version, current=info.current_version)
            )
        else:
            self.update_banner.setVisible(False)
            if manual:
                self._set_status(tr("update.up_to_date", current=info.current_version))

    def _start_in_app_update(self) -> None:
        if self._latest_update_info is None or self._update_install_worker is not None:
            return
        self.update_download_btn.setEnabled(False)
        self.update_dismiss_btn.setEnabled(False)
        self.check_update_btn.setEnabled(False)
        self.update_progress_bar.setRange(0, 0)
        self.update_progress_bar.setVisible(True)
        self.update_banner_label.setText(tr("update.installing"))
        self._set_status(tr("update.installing"))

        worker = UpdateInstallWorker(self._latest_update_info)
        worker.progress.connect(self._on_update_install_progress)
        self._update_install_thread, self._update_install_worker = start_worker(
            self,
            worker,
            on_finished=self._on_update_install_finished,
            on_error=self._on_update_install_error,
        )

    def _on_update_install_progress(self, downloaded: int, total: int) -> None:
        if total > 0:
            pct = min(100, int((downloaded * 100) / total))
            self.update_progress_bar.setRange(0, 100)
            self.update_progress_bar.setValue(pct)
            msg = tr("update.installing_pct", pct=pct)
            self.update_banner_label.setText(msg)
            self._set_status(msg)
        else:
            self.update_progress_bar.setRange(0, 0)

    def _on_update_install_finished(self, result: UpdateApplyResult) -> None:
        self._update_install_worker = None
        self._update_install_thread = None
        self.update_progress_bar.setVisible(False)
        self.check_update_btn.setEnabled(True)
        self.update_dismiss_btn.setEnabled(True)

        if result.success:
            self._set_status(result.message)
            if result.relaunch_required:
                self.update_banner_label.setText(result.message)
                QTimer.singleShot(250, self._quit_for_update_restart)
            else:
                self.update_banner_label.setText(result.message)
                self.update_download_btn.setVisible(False)
                QMessageBox.information(self, tr("app.title"), result.message)
        else:
            self.update_download_btn.setEnabled(True)
            msg = tr("update.install_failed", error=result.message)
            self._set_status(msg)
            if self._latest_update_info is not None:
                self.update_banner_label.setText(
                    tr(
                        "update.available",
                        latest=self._latest_update_info.latest_version,
                        current=self._latest_update_info.current_version,
                    )
                )
            QMessageBox.warning(self, tr("app.title"), msg)

    def _on_update_install_error(self, message: str) -> None:
        self._update_install_worker = None
        self._update_install_thread = None
        self.update_progress_bar.setVisible(False)
        self.update_download_btn.setEnabled(True)
        self.update_dismiss_btn.setEnabled(True)
        self.check_update_btn.setEnabled(True)
        msg = tr("update.install_failed", error=message)
        self._set_status(msg)
        if self._latest_update_info is not None:
            self.update_banner_label.setText(
                tr(
                    "update.available",
                    latest=self._latest_update_info.latest_version,
                    current=self._latest_update_info.current_version,
                )
            )
        QMessageBox.warning(self, tr("app.title"), msg)

    def _quit_for_update_restart(self) -> None:
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def _on_theme_changed(self, _index: int) -> None:
        mode = self.theme_combo.currentData() or "system"
        self.apply_theme(str(mode), persist=True)

    def _on_os_color_scheme_changed(self, _scheme) -> None:
        if self._theme_mode == "system":
            self.apply_theme("system", persist=False)

    def apply_theme(self, mode: str, persist: bool = True) -> None:
        """Apply Light, Dark, or System (Device) theme cleanly across the window."""
        chosen = mode if mode in THEME_MODES else "system"
        self._theme_mode = chosen
        if persist:
            save_theme_pref(chosen)

        idx = self.theme_combo.findData(chosen)
        if idx >= 0 and self.theme_combo.currentIndex() != idx:
            self.theme_combo.blockSignals(True)
            self.theme_combo.setCurrentIndex(idx)
            self.theme_combo.blockSignals(False)

        apply_app_theme(chosen)
        for _key, tab in self._tabs:
            apply_fn = getattr(tab, "apply_theme", None)
            if callable(apply_fn):
                apply_fn()

    def _on_language_changed(self, _index: int) -> None:
        code = self.lang_combo.currentData() or "en"
        self.apply_language(str(code))

    def apply_language(self, code: str) -> None:
        """Switch the active UI language and RTL/LTR layout direction live."""
        chosen = set_language(code)
        combo_idx = self.lang_combo.findData(chosen)
        if combo_idx >= 0 and self.lang_combo.currentIndex() != combo_idx:
            self.lang_combo.blockSignals(True)
            self.lang_combo.setCurrentIndex(combo_idx)
            self.lang_combo.blockSignals(False)

        app = QApplication.instance()
        if app is not None:
            direction = (
                Qt.LayoutDirection.RightToLeft if is_rtl(chosen) else Qt.LayoutDirection.LeftToRight
            )
            app.setLayoutDirection(direction)
            self.setLayoutDirection(direction)

        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("app.title"))
        self.subtitle_label.setText(tr("app.subtitle"))
        self.auto_update_cb.setText(tr("update.auto_check"))
        self.check_update_btn.setText(tr("update.check_btn"))
        self._refresh_shell_menu_btn()
        self.update_download_btn.setText(tr("update.download"))
        self.update_dismiss_btn.setText(tr("update.dismiss"))
        if self._latest_update_info is not None and self._latest_update_info.update_available:
            self.update_banner_label.setText(
                tr(
                    "update.available",
                    latest=self._latest_update_info.latest_version,
                    current=self._latest_update_info.current_version,
                )
            )
        self.theme_label.setText(tr("app.theme"))
        for idx, mode in enumerate(THEME_MODES):
            self.theme_combo.setItemText(idx, tr(f"theme.{mode}"))
        self.lang_label.setText(tr("app.language"))
        for idx, (key, tab) in enumerate(self._tabs):
            self._nav_buttons[idx].setText(tr(key))
            retranslate_fn = getattr(tab, "retranslate_ui", None)
            if callable(retranslate_fn):
                retranslate_fn()
        self.statusBar().showMessage(tr("app.ready"))

    def switch_tab(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        if 0 <= index < len(self._nav_buttons):
            self._nav_buttons[index].setChecked(True)

    def _set_status(self, message: str) -> None:
        self.statusBar().showMessage(message)

    def _send_text_to_calculator(self, text: str) -> None:
        self.switch_tab(0)
        self.calculator_tab.mode_combo.setCurrentIndex(1)
        self.calculator_tab.text_input.setPlainText(text)
        self._set_status(tr("codec.sent_to_hash"))

    def _apply_initial_path(self, path: Path) -> None:
        if path.is_file():
            self.switch_tab(0)
            self.calculator_tab.load_files([path])
        elif path.is_dir():
            self.search_tab.set_directory(path)
            self.duplicates_tab.set_directory(path)
            self.switch_tab(1)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._update_worker is not None:
            self._update_worker.cancel()
        if self._update_install_worker is not None:
            self._update_install_worker.cancel()
        for _, tab in self._tabs:
            stop_fn = getattr(tab, "stop_background_tasks", None)
            if callable(stop_fn):
                stop_fn()
        super().closeEvent(event)
