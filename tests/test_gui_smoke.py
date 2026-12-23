"""Offscreen smoke test for the PySide6 GUI."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from hash_finder.core.updater import UpdateInfo
from hash_finder.gui.main_window import MainWindow
from hash_finder.gui.tabs.search_tab import _safe_csv_cell
from hash_finder.gui.theme import active_palette


def test_safe_csv_cell_neutralizes_formulas() -> None:
    assert _safe_csv_cell("=CMD()") == "'=CMD()"
    assert _safe_csv_cell("+1+1") == "'+1+1"
    assert _safe_csv_cell("-2+3") == "'-2+3"
    assert _safe_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert _safe_csv_cell("normal_file.iso") == "normal_file.iso"


def test_main_window_smoke(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(initial_path=tmp_path)

    # Switch through all 6 tabs
    for idx in range(6):
        window.switch_tab(idx)
        assert window.stack.currentIndex() == idx

    # Test text hashing in CalculatorTab
    window.switch_tab(0)
    window.calculator_tab.mode_combo.setCurrentIndex(1)
    window.calculator_tab.text_input.setPlainText("linux")
    app.processEvents()
    sha256_digest = window.calculator_tab._current_digests.get("SHA-256")
    assert sha256_digest is not None
    window.calculator_tab.expected_input.setText(sha256_digest)
    assert "MATCH" in window.calculator_tab.verify_badge.text()

    # Test live hash identification in IdentifierTab
    window.switch_tab(3)
    window.identifier_tab.hash_input.setText(sha256_digest)
    app.processEvents()
    assert window.identifier_tab.table.rowCount() >= 1

    # Test HMAC mode + Batch/Manifest tab mode
    window.switch_tab(0)
    window.calculator_tab.hmac_cb.setChecked(True)
    window.calculator_tab.hmac_key_input.setText("secret")
    app.processEvents()
    assert window.calculator_tab.table.item(0, 0).text() == "HMAC-MD5"
    window.calculator_tab.mode_combo.setCurrentIndex(2)
    assert window.calculator_tab.output_stack.currentIndex() == 1

    # Test live i18n switching including RTL Arabic and back to English
    window.apply_language("es")
    assert window.layoutDirection() == Qt.LayoutDirection.LeftToRight
    window.apply_language("ar")
    assert window.layoutDirection() == Qt.LayoutDirection.RightToLeft
    window.apply_language("en")
    assert window.layoutDirection() == Qt.LayoutDirection.LeftToRight

    # Test Light / Dark / System theme switching live
    window.apply_theme("light", persist=False)
    assert active_palette().name == "light"
    assert "#F4F6FA" in app.styleSheet()
    window.apply_theme("dark", persist=False)
    assert active_palette().name == "dark"
    assert "#0F1117" in app.styleSheet()
    window.apply_theme("system", persist=False)

    # Test Encoder / Decoder tab (Tab 4) + Swap + Send to Hash Calculator
    window.switch_tab(4)
    window.codec_tab.input_edit.setPlainText("linux")
    app.processEvents()
    assert window.codec_tab.output_edit.toPlainText() == "bGludXg="
    window.codec_tab.swap_btn.click()
    app.processEvents()
    assert window.codec_tab.output_edit.toPlainText() == "linux"
    window.codec_tab.send_hash_btn.click()
    app.processEvents()
    assert window.stack.currentIndex() == 0
    assert window.calculator_tab.text_input.toPlainText() == "linux"

    # Test Passwords & Entropy tab (Tab 5) + sidebar context menu button label
    window.switch_tab(5)
    assert len(window.password_tab.generated_edit.text()) == 20
    window.password_tab.mode_combo.setCurrentIndex(1)
    app.processEvents()
    assert "-" in window.password_tab.generated_edit.text()
    window.password_tab.send_hash_btn.click()
    app.processEvents()
    assert window.stack.currentIndex() == 0
    assert window.shell_menu_btn.text() in ("Add Right-Click Menu", "Remove Right-Click Menu")

    # Test update notification banner show/hide + in-app progress widgets
    assert window.update_banner.isVisible() is False
    assert window.update_progress_bar.isVisible() is False
    assert window.update_download_btn.text() == "Update Now"
    window.show_update_info(
        UpdateInfo(
            update_available=True,
            current_version="1.3.0",
            latest_version="1.4.0",
            release_url="https://github.com/gokulkrishnar16/linux-hash-finder/releases/tag/v1.4.0",
        )
    )
    assert window.update_banner.isHidden() is False
    assert "1.4.0" in window.update_banner_label.text()
    window._on_update_install_progress(50, 100)
    assert window.update_progress_bar.value() == 50
    window.update_dismiss_btn.click()
    assert window.update_banner.isHidden() is True

    window.close()
