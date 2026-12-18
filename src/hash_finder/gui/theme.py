"""Modern desktop studio theme engine supporting Light, Dark, and System (Device) modes."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication, QWidget

THEME_MODES: tuple[str, ...] = ("system", "dark", "light")


@dataclass(frozen=True, slots=True)
class ThemePalette:
    """Cohesive semantic color tokens for Light or Dark studio surfaces."""

    name: str
    window_bg: str
    sidebar_bg: str
    card_bg: str
    input_bg: str
    hover_bg: str
    alt_row_bg: str
    selection_bg: str
    selection_fg: str
    border: str
    border_strong: str
    text: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_fg: str
    accent_soft_bg: str
    accent_disabled_bg: str
    accent_disabled_fg: str
    success_fg: str
    success_bg: str
    success_border: str
    warning_fg: str
    error_fg: str
    error_bg: str
    error_border: str
    danger_hover_fg: str
    info_fg: str
    chip_bg: str
    scrollbar_handle: str


DARK_PALETTE = ThemePalette(
    name="dark",
    window_bg="#0F1117",
    sidebar_bg="#151922",
    card_bg="#171B24",
    input_bg="#0B0D12",
    hover_bg="#212735",
    alt_row_bg="#141821",
    selection_bg="#1E3A5F",
    selection_fg="#F8FAFC",
    border="#262C3A",
    border_strong="#3B4357",
    text="#EEF2F6",
    text_muted="#8E98AB",
    accent="#4F8CFF",
    accent_hover="#6BA0FF",
    accent_pressed="#3A75E8",
    accent_fg="#FFFFFF",
    accent_soft_bg="#18253E",
    accent_disabled_bg="#1E2636",
    accent_disabled_fg="#64748B",
    success_fg="#34D399",
    success_bg="#102C24",
    success_border="#1F7A5C",
    warning_fg="#FBBF24",
    error_fg="#F87171",
    error_bg="#34181D",
    error_border="#B91C1C",
    danger_hover_fg="#FFFFFF",
    info_fg="#60A5FA",
    chip_bg="#1D2330",
    scrollbar_handle="#323A4D",
)

LIGHT_PALETTE = ThemePalette(
    name="light",
    window_bg="#F4F6FA",
    sidebar_bg="#FFFFFF",
    card_bg="#FFFFFF",
    input_bg="#F8FAFC",
    hover_bg="#EAEFF7",
    alt_row_bg="#F8FAFC",
    selection_bg="#DBEAFE",
    selection_fg="#0F172A",
    border="#E2E8F0",
    border_strong="#CBD5E1",
    text="#0F172A",
    text_muted="#64748B",
    accent="#2563EB",
    accent_hover="#1D4ED8",
    accent_pressed="#1E40AF",
    accent_fg="#FFFFFF",
    accent_soft_bg="#EFF6FF",
    accent_disabled_bg="#E2E8F0",
    accent_disabled_fg="#94A3B8",
    success_fg="#15803D",
    success_bg="#DCFCE7",
    success_border="#86EFAC",
    warning_fg="#B45309",
    error_fg="#B91C1C",
    error_bg="#FEE2E2",
    error_border="#FCA5A5",
    danger_hover_fg="#FFFFFF",
    info_fg="#2563EB",
    chip_bg="#F1F5F9",
    scrollbar_handle="#CBD5E1",
)

_ACTIVE_PALETTE: ThemePalette = DARK_PALETTE


def build_stylesheet(p: ThemePalette) -> str:
    """Compile the full Qt QSS stylesheet for a given ThemePalette."""
    return f"""
QMainWindow, QWidget {{
    background-color: {p.window_bg};
    color: {p.text};
    font-family: "Inter", "Segoe UI", "Ubuntu", "Cantarell", "Noto Sans", sans-serif;
    font-size: 13px;
}}

QLabel, QCheckBox {{
    background-color: transparent;
}}

QFrame#Sidebar {{
    background-color: {p.sidebar_bg};
    border-right: 1px solid {p.border};
}}

QLabel#AppTitle {{
    color: {p.text};
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 0.3px;
}}

QLabel#AppSubtitle {{
    color: {p.text_muted};
    font-size: 11px;
}}

QLabel#SectionTitle {{
    color: {p.text};
    font-size: 17px;
    font-weight: 700;
}}

QLabel#MutedLabel {{
    color: {p.text_muted};
    font-size: 12px;
}}

QLabel#FieldHeader {{
    color: {p.text};
    font-size: 13px;
    font-weight: 600;
}}

QLabel#FileTitleLabel {{
    color: {p.text};
    font-size: 14px;
    font-weight: 600;
}}

QLabel[statusKind="muted"] {{
    color: {p.text_muted};
    font-weight: 500;
}}

QLabel[statusKind="ok"] {{
    color: {p.success_fg};
    font-weight: 700;
}}

QLabel[statusKind="error"] {{
    color: {p.error_fg};
    font-weight: 600;
}}

QLabel#VerifyBadge {{
    padding: 6px 12px;
    border-radius: 7px;
    font-weight: 700;
}}

QLabel#VerifyBadge[badgeState="idle"] {{
    background-color: {p.chip_bg};
    color: {p.text_muted};
    border: 1px solid {p.border};
}}

QLabel#VerifyBadge[badgeState="match"] {{
    background-color: {p.success_bg};
    color: {p.success_fg};
    border: 1px solid {p.success_border};
}}

QLabel#VerifyBadge[badgeState="mismatch"] {{
    background-color: {p.error_bg};
    color: {p.error_fg};
    border: 1px solid {p.error_border};
}}

QFrame#UpdateBanner {{
    background-color: {p.accent_soft_bg};
    border-bottom: 1px solid {p.accent};
}}

QLabel#UpdateBannerLabel {{
    color: {p.accent};
    font-weight: 700;
}}

QPushButton.NavButton {{
    background-color: transparent;
    color: {p.text_muted};
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
    text-align: left;
    font-weight: 600;
    font-size: 13px;
}}

QPushButton.NavButton:hover {{
    background-color: {p.hover_bg};
    color: {p.text};
}}

QPushButton.NavButton:checked {{
    background-color: {p.accent_soft_bg};
    color: {p.accent};
    border: 1px solid {p.accent};
}}

QGroupBox, QFrame#Card {{
    background-color: {p.card_bg};
    border: 1px solid {p.border};
    border-radius: 10px;
}}

QGroupBox {{
    margin-top: 12px;
    padding: 16px 14px 12px 14px;
    font-weight: 700;
    font-size: 12px;
    color: {p.accent};
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    background-color: {p.window_bg};
}}

QFrame#DropZone {{
    background-color: {p.card_bg};
    border: 2px dashed {p.border_strong};
    border-radius: 10px;
}}

QFrame#DropZone[dragActive="true"] {{
    border-color: {p.accent};
    background-color: {p.accent_soft_bg};
}}

QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox {{
    background-color: {p.input_bg};
    color: {p.text};
    border: 1px solid {p.border};
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: {p.selection_bg};
    selection-color: {p.selection_fg};
}}

QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
    border: 1px solid {p.accent};
}}

QComboBox::drop-down {{
    border: none;
    width: 24px;
}}

QComboBox QAbstractItemView {{
    background-color: {p.card_bg};
    color: {p.text};
    border: 1px solid {p.border_strong};
    selection-background-color: {p.selection_bg};
    selection-color: {p.selection_fg};
    outline: none;
}}

QPushButton {{
    background-color: {p.chip_bg};
    color: {p.text};
    border: 1px solid {p.border};
    border-radius: 7px;
    padding: 6px 14px;
    font-weight: 600;
}}

QPushButton:hover {{
    background-color: {p.hover_bg};
    border-color: {p.border_strong};
}}

QPushButton:pressed {{
    background-color: {p.selection_bg};
}}

QPushButton:disabled {{
    color: {p.accent_disabled_fg};
    background-color: {p.card_bg};
    border-color: {p.border};
}}

QPushButton[chipKind="detect"] {{
    background-color: {p.accent_soft_bg};
    color: {p.accent};
    border: 1px solid {p.border};
    border-radius: 6px;
    padding: 2px 9px;
    font-size: 11px;
    font-weight: 700;
}}

QPushButton[chipKind="detect"]:hover {{
    border-color: {p.accent};
}}

QPushButton#PrimaryButton {{
    background-color: {p.accent};
    color: {p.accent_fg};
    border: 1px solid {p.accent};
}}

QPushButton#PrimaryButton:hover {{
    background-color: {p.accent_hover};
    border-color: {p.accent_hover};
}}

QPushButton#PrimaryButton:pressed {{
    background-color: {p.accent_pressed};
}}

QPushButton#PrimaryButton:disabled {{
    background-color: {p.accent_disabled_bg};
    color: {p.accent_disabled_fg};
    border-color: {p.border};
}}

QPushButton#DangerButton {{
    background-color: {p.error_bg};
    color: {p.error_fg};
    border: 1px solid {p.error_border};
}}

QPushButton#DangerButton:hover {{
    background-color: {p.error_border};
    color: {p.danger_hover_fg};
}}

QTableWidget, QTreeWidget {{
    background-color: {p.card_bg};
    alternate-background-color: {p.alt_row_bg};
    color: {p.text};
    border: 1px solid {p.border};
    border-radius: 9px;
    gridline-color: {p.border};
    selection-background-color: {p.selection_bg};
    selection-color: {p.selection_fg};
}}

QHeaderView::section {{
    background-color: {p.sidebar_bg};
    color: {p.text_muted};
    border: none;
    border-bottom: 1px solid {p.border};
    border-right: 1px solid {p.border};
    padding: 7px 10px;
    font-weight: 600;
}}

QProgressBar {{
    background-color: {p.chip_bg};
    border: 1px solid {p.border};
    border-radius: 6px;
    text-align: center;
    color: {p.text};
    min-height: 18px;
}}

QProgressBar::chunk {{
    background-color: {p.accent};
    border-radius: 5px;
}}

QCheckBox {{
    spacing: 6px;
    color: {p.text};
}}

QStatusBar {{
    background-color: {p.sidebar_bg};
    border-top: 1px solid {p.border};
    color: {p.text_muted};
}}

QTabBar::tab {{
    background-color: {p.sidebar_bg};
    color: {p.text_muted};
    border: 1px solid {p.border};
    border-bottom: none;
    padding: 7px 14px;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    margin-right: 4px;
}}

QTabBar::tab:selected {{
    background-color: {p.card_bg};
    color: {p.accent};
    border-color: {p.accent};
}}

QScrollBar:vertical {{
    background: transparent;
    width: 9px;
    margin: 2px;
}}

QScrollBar::handle:vertical {{
    background: {p.scrollbar_handle};
    border-radius: 4px;
    min-height: 24px;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 9px;
    margin: 2px;
}}

QScrollBar::handle:horizontal {{
    background: {p.scrollbar_handle};
    border-radius: 4px;
    min-width: 24px;
}}

QScrollBar::add-line, QScrollBar::sub-line,
QScrollBar::add-page, QScrollBar::sub-page {{
    background: none;
    border: none;
}}

QMessageBox, QDialog {{
    background-color: {p.card_bg};
    color: {p.text};
}}

QToolTip {{
    background-color: {p.card_bg};
    color: {p.text};
    border: 1px solid {p.border_strong};
    padding: 4px 8px;
    border-radius: 6px;
}}
"""


APP_STYLESHEET = build_stylesheet(DARK_PALETTE)


def resolve_effective_theme(mode: str, app: QApplication | None = None) -> str:
    """Resolve 'system', 'dark', or 'light' into 'dark' or 'light'."""
    if mode in ("dark", "light"):
        return mode

    hints = QGuiApplication.styleHints() if app is None else app.styleHints()
    if hints is not None:
        scheme = hints.colorScheme()
        if scheme == Qt.ColorScheme.Light:
            return "light"
        if scheme == Qt.ColorScheme.Dark:
            return "dark"

    if app is not None:
        window_color = app.palette().color(QPalette.ColorRole.Window)
        if window_color.isValid() and window_color.lightness() >= 128:
            return "light"
    return "dark"


def active_palette() -> ThemePalette:
    """Return the currently active ThemePalette."""
    return _ACTIVE_PALETTE


def theme_color(kind: str) -> QColor:
    """Return a theme-aware QColor for tables and status indicators."""
    p = _ACTIVE_PALETTE
    mapping = {
        "success": p.success_fg,
        "info": p.info_fg,
        "warning": p.warning_fg,
        "error": p.error_fg,
        "muted": p.text_muted,
        "accent": p.accent,
        "text": p.text,
    }
    return QColor(mapping.get(kind, p.text))


def set_widget_state(widget: QWidget, property_name: str, value: str) -> None:
    """Update a dynamic Qt stylesheet property and repolish the widget."""
    widget.setProperty(property_name, value)
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def _build_qpalette(p: ThemePalette) -> QPalette:
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(p.window_bg))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(p.text))
    pal.setColor(QPalette.ColorRole.Base, QColor(p.input_bg))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(p.alt_row_bg))
    pal.setColor(QPalette.ColorRole.Text, QColor(p.text))
    pal.setColor(QPalette.ColorRole.Button, QColor(p.chip_bg))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(p.text))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(p.selection_bg))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(p.selection_fg))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(p.text_muted))
    return pal


def apply_app_theme(mode: str, app: QApplication | None = None) -> ThemePalette:
    """Apply resolved Light or Dark theme globally to the QApplication."""
    global _ACTIVE_PALETTE
    target_app = app or QApplication.instance()
    effective = resolve_effective_theme(mode, target_app if isinstance(target_app, QApplication) else None)
    palette = LIGHT_PALETTE if effective == "light" else DARK_PALETTE
    _ACTIVE_PALETTE = palette

    if isinstance(target_app, QApplication):
        target_app.setPalette(_build_qpalette(palette))
        target_app.setStyleSheet(build_stylesheet(palette))
    return palette


def monospace_font(point_size: int = 10) -> QFont:
    """Return the best available monospace font for digests and paths."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPointSize(point_size)
    return font
