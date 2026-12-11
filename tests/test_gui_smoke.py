"""Offscreen smoke test for the PySide6 GUI."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from hash_finder.gui.main_window import MainWindow
from hash_finder.gui.tabs.search_tab import _safe_csv_cell


def test_safe_csv_cell_neutralizes_formulas() -> None:
    assert _safe_csv_cell("=CMD()") == "'=CMD()"
    assert _safe_csv_cell("+1+1") == "'+1+1"
    assert _safe_csv_cell("-2+3") == "'-2+3"
    assert _safe_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert _safe_csv_cell("normal_file.iso") == "normal_file.iso"


def test_main_window_smoke(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(initial_path=tmp_path)

    # Switch through all 4 tabs
    for idx in range(4):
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

    window.close()
