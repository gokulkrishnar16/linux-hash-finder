"""Main application window with sidebar navigation, live i18n, and update notifications."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QCloseEvent, QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..core.i18n import SUPPORTED_LANGUAGES, is_rtl, set_language, tr
from ..core.updater import (
    RELEASES_PAGE_URL,
    UpdateInfo,
    load_auto_update_pref,
    save_auto_update_pref,
)
from .tabs.calculator_tab import CalculatorTab
from .tabs.duplicates_tab import DuplicatesTab
from .tabs.identifier_tab import IdentifierTab
from .tabs.search_tab import SearchTab
from .workers import UpdateCheckWorker, start_worker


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
        self._latest_update_info: UpdateInfo | None = None
        self._manual_update_check = False

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(235)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(14, 18, 14, 14)
        side_layout.setSpacing(8)

        self.title_label = QLabel()
        self.title_label.setObjectName("AppTitle")
        self.subtitle_label = QLabel()
        self.subtitle_label.setObjectName("AppSubtitle")
        side_layout.addWidget(self.title_label)
        side_layout.addWidget(self.subtitle_label)
        side_layout.addSpacing(14)

        self.stack = QStackedWidget()
        self.calculator_tab = CalculatorTab(self._set_status)
        self.search_tab = SearchTab(self._set_status)
        self.duplicates_tab = DuplicatesTab(self._set_status)
        self.identifier_tab = IdentifierTab(self._set_status)

        self._tabs = [
            ("nav.calculator", self.calculator_tab),
            ("nav.search", self.search_tab),
            ("nav.duplicates", self.duplicates_tab),
            ("nav.identifier", self.identifier_tab),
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
        self.update_banner.setVisible(False)
        self.update_banner.setStyleSheet(
            "QFrame { background-color: #0E3A2A; border-bottom: 1px solid #00FF9D; }"
        )
        banner_layout = QHBoxLayout(self.update_banner)
        banner_layout.setContentsMargins(16, 8, 16, 8)
        banner_layout.setSpacing(10)

        self.update_banner_label = QLabel()
        self.update_banner_label.setStyleSheet("color: #00FF9D; font-weight: 700;")
        banner_layout.addWidget(self.update_banner_label, 1)

        self.update_download_btn = QPushButton()
        self.update_download_btn.setObjectName("PrimaryButton")
        self.update_download_btn.clicked.connect(self._open_update_download)
        banner_layout.addWidget(self.update_download_btn)

        self.update_dismiss_btn = QPushButton()
        self.update_dismiss_btn.clicked.connect(self.update_banner.hide)
        banner_layout.addWidget(self.update_dismiss_btn)

        right_layout.addWidget(self.update_banner)
        right_layout.addWidget(self.stack, 1)

        outer.addWidget(sidebar)
        outer.addWidget(right_panel, 1)

        self.retranslate_ui()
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
            self.update_banner.setVisible(True)
            self._set_status(
                tr("update.available", latest=info.latest_version, current=info.current_version)
            )
        else:
            self.update_banner.setVisible(False)
            if manual:
                self._set_status(tr("update.up_to_date", current=info.current_version))

    def _open_update_download(self) -> None:
        url = (
            self._latest_update_info.release_url
            if self._latest_update_info is not None
            else RELEASES_PAGE_URL
        )
        if url.startswith("https://github.com/gokulkrishnar16/linux-hash-finder/"):
            QDesktopServices.openUrl(QUrl(url))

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
        for _, tab in self._tabs:
            stop_fn = getattr(tab, "stop_background_tasks", None)
            if callable(stop_fn):
                stop_fn()
        super().closeEvent(event)
