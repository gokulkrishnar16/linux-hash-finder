"""Dark Linux desktop QSS theme and typography helpers."""

from __future__ import annotations

from PySide6.QtGui import QFont, QFontDatabase

APP_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0D1117;
    color: #E6EDF3;
    font-family: "Inter", "Ubuntu", "Cantarell", "Noto Sans", "Segoe UI", sans-serif;
    font-size: 13px;
}

QLabel, QCheckBox {
    background-color: transparent;
}

QFrame#Sidebar {
    background-color: #161B22;
    border-right: 1px solid #30363D;
}

QLabel#AppTitle {
    color: #00FF9D;
    font-size: 17px;
    font-weight: 700;
    letter-spacing: 0.4px;
}

QLabel#AppSubtitle {
    color: #8B949E;
    font-size: 11px;
}

QLabel#SectionTitle {
    color: #E6EDF3;
    font-size: 16px;
    font-weight: 700;
}

QLabel#MutedLabel {
    color: #8B949E;
    font-size: 12px;
}

QPushButton.NavButton {
    background-color: transparent;
    color: #8B949E;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 10px 14px;
    text-align: left;
    font-weight: 600;
    font-size: 13px;
}

QPushButton.NavButton:hover {
    background-color: #21262D;
    color: #E6EDF3;
}

QPushButton.NavButton:checked {
    background-color: #1B2838;
    color: #00FF9D;
    border: 1px solid #00FF9D;
}

QGroupBox, QFrame#Card {
    background-color: #161B22;
    border: 1px solid #30363D;
    border-radius: 10px;
}

QGroupBox {
    margin-top: 10px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
    color: #38BDF8;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    background-color: #0D1117;
}

QFrame#DropZone {
    background-color: #11161E;
    border: 2px dashed #30363D;
    border-radius: 10px;
}

QFrame#DropZone[dragActive="true"] {
    border-color: #00FF9D;
    background-color: #13221F;
}

QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox {
    background-color: #0D1117;
    color: #E6EDF3;
    border: 1px solid #30363D;
    border-radius: 6px;
    padding: 6px 10px;
    selection-background-color: #1F6FEB;
}

QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #38BDF8;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QPushButton {
    background-color: #21262D;
    color: #E6EDF3;
    border: 1px solid #30363D;
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #30363D;
    border-color: #8B949E;
}

QPushButton:disabled {
    color: #484F58;
    background-color: #161B22;
    border-color: #21262D;
}

QPushButton#PrimaryButton {
    background-color: #00C97B;
    color: #090A0F;
    border: 1px solid #00FF9D;
}

QPushButton#PrimaryButton:hover {
    background-color: #00FF9D;
}

QPushButton#PrimaryButton:disabled {
    background-color: #193C30;
    color: #4D7C6B;
    border-color: #1F4E3E;
}

QPushButton#DangerButton {
    background-color: #3D1A1E;
    color: #FF7B72;
    border: 1px solid #F85149;
}

QPushButton#DangerButton:hover {
    background-color: #F85149;
    color: #0D1117;
}

QTableWidget, QTreeWidget {
    background-color: #0D1117;
    alternate-background-color: #131820;
    color: #E6EDF3;
    border: 1px solid #30363D;
    border-radius: 8px;
    gridline-color: #21262D;
    selection-background-color: #1B2D44;
    selection-color: #E6EDF3;
}

QHeaderView::section {
    background-color: #161B22;
    color: #8B949E;
    border: none;
    border-bottom: 1px solid #30363D;
    border-right: 1px solid #21262D;
    padding: 6px 10px;
    font-weight: 600;
}

QProgressBar {
    background-color: #161B22;
    border: 1px solid #30363D;
    border-radius: 6px;
    text-align: center;
    color: #E6EDF3;
    min-height: 18px;
}

QProgressBar::chunk {
    background-color: #00C97B;
    border-radius: 5px;
}

QCheckBox {
    spacing: 6px;
    color: #E6EDF3;
}

QStatusBar {
    background-color: #161B22;
    border-top: 1px solid #30363D;
    color: #8B949E;
}

QTabBar::tab {
    background-color: #161B22;
    color: #8B949E;
    border: 1px solid #30363D;
    border-bottom: none;
    padding: 7px 14px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 4px;
}

QTabBar::tab:selected {
    background-color: #0D1117;
    color: #00FF9D;
    border-color: #00FF9D;
}
"""


def monospace_font(point_size: int = 10) -> QFont:
    """Return the best available monospace font for digests and paths."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPointSize(point_size)
    return font
