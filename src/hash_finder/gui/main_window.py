"""Main application window with sidebar navigation."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QButtonGroup,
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
from .tabs.calculator_tab import CalculatorTab
from .tabs.duplicates_tab import DuplicatesTab
from .tabs.identifier_tab import IdentifierTab
from .tabs.search_tab import SearchTab


class MainWindow(QMainWindow):
    """Primary window hosting all four Hash Finder tools."""

    def __init__(self, initial_path: Path | None = None) -> None:
        super().__init__()
        self.setWindowTitle(__app_name__)
        self.resize(1120, 740)
        self.setMinimumSize(900, 600)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(230)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(14, 18, 14, 14)
        side_layout.setSpacing(8)

        title = QLabel("HASH FINDER")
        title.setObjectName("AppTitle")
        subtitle = QLabel("Linux Integrity & Audit Suite")
        subtitle.setObjectName("AppSubtitle")
        side_layout.addWidget(title)
        side_layout.addWidget(subtitle)
        side_layout.addSpacing(14)

        self.stack = QStackedWidget()
        self.calculator_tab = CalculatorTab(self._set_status)
        self.search_tab = SearchTab(self._set_status)
        self.duplicates_tab = DuplicatesTab(self._set_status)
        self.identifier_tab = IdentifierTab(self._set_status)

        self._tabs = [
            ("Hash Calculator", self.calculator_tab),
            ("Find by Hash", self.search_tab),
            ("Duplicate Finder", self.duplicates_tab),
            ("Hash Identifier", self.identifier_tab),
        ]

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self._nav_buttons: list[QPushButton] = []

        for idx, (label, widget) in enumerate(self._tabs):
            self.stack.addWidget(widget)
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setProperty("class", "NavButton")
            btn.clicked.connect(lambda _checked=False, i=idx: self.switch_tab(i))
            self.nav_group.addButton(btn, idx)
            self._nav_buttons.append(btn)
            side_layout.addWidget(btn)

        side_layout.addStretch()

        version_lbl = QLabel(f"v{__version__} • PySide6")
        version_lbl.setObjectName("AppSubtitle")
        side_layout.addWidget(version_lbl)

        outer.addWidget(sidebar)
        outer.addWidget(self.stack, 1)

        self.statusBar().showMessage("Ready")
        self.switch_tab(0)

        if initial_path is not None:
            self._apply_initial_path(initial_path)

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
        for _, tab in self._tabs:
            stop_fn = getattr(tab, "stop_background_tasks", None)
            if callable(stop_fn):
                stop_fn()
        super().closeEvent(event)
