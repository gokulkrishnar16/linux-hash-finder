"""Hash Type Identifier and Local Wordlist Lookup tab."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.identifier import identify_hash
from ...core.wordlist import WORDLIST_ALGORITHMS, WordlistResult
from ..theme import monospace_font
from ..workers import WordlistWorker, start_worker

_SAMPLE_HASHES: dict[str, str] = {
    "SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "MD5": "d41d8cd98f00b204e9800998ecf8427e",
    "bcrypt": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
    "yescrypt": "$y$j9T$5k6P8F3eX4qB8T9vQ1w2x.$aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ABCDEF",
    "sha512crypt": "$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnop",
}


class IdentifierTab(QWidget):
    """Identify unknown hash formats and optionally test against a local wordlist."""

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._thread = None
        self._worker = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        title = QLabel("Hash Type Identifier & Wordlist Lookup")
        title.setObjectName("SectionTitle")
        root.addWidget(title)

        # Hash input + sample chips
        input_row = QHBoxLayout()
        input_row.addWidget(QLabel("Hash String:"))
        self.hash_input = QLineEdit()
        self.hash_input.setFont(monospace_font(10))
        self.hash_input.setPlaceholderText(
            "Paste any hash ($6$..., $y$..., $2b$..., $argon2id$..., MD5, SHA-256, NTLM, etc.)"
        )
        self.hash_input.textChanged.connect(self._identify_live)
        input_row.addWidget(self.hash_input, 1)

        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self.hash_input.clear)
        input_row.addWidget(clear_btn)
        root.addLayout(input_row)

        samples_row = QHBoxLayout()
        samples_label = QLabel("Samples:")
        samples_label.setObjectName("MutedLabel")
        samples_row.addWidget(samples_label)
        for label, sample in _SAMPLE_HASHES.items():
            btn = QPushButton(label)
            btn.clicked.connect(lambda _c=False, s=sample: self.hash_input.setText(s))
            samples_row.addWidget(btn)
        samples_row.addStretch()
        self.length_label = QLabel("Length: 0 chars")
        self.length_label.setObjectName("MutedLabel")
        samples_row.addWidget(self.length_label)
        root.addLayout(samples_row)

        # Identification table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Candidate Algorithm", "Confidence", "Hashcat Mode", "John Format", "Description"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, 1)

        # Local wordlist lookup group
        wl_group = QGroupBox("Local Wordlist Lookup (Authorized Audit / Recovery)")
        wl_layout = QVBoxLayout(wl_group)
        wl_layout.setSpacing(8)

        wl_row = QHBoxLayout()
        wl_row.addWidget(QLabel("Wordlist:"))
        default_wl = "/usr/share/wordlists/rockyou.txt" if os.name == "posix" else ""
        self.wordlist_input = QLineEdit(default_wl)
        self.wordlist_input.setPlaceholderText("Select a local wordlist file (.txt)...")
        self.wordlist_input.setFont(monospace_font(10))
        wl_row.addWidget(self.wordlist_input, 1)

        browse_wl_btn = QPushButton("Browse...")
        browse_wl_btn.clicked.connect(self._browse_wordlist)
        wl_row.addWidget(browse_wl_btn)

        wl_row.addWidget(QLabel("Algorithm:"))
        self.wl_algo_combo = QComboBox()
        self.wl_algo_combo.addItems(WORDLIST_ALGORITHMS)
        wl_row.addWidget(self.wl_algo_combo)

        self.lookup_btn = QPushButton("Run Lookup")
        self.lookup_btn.setObjectName("PrimaryButton")
        self.lookup_btn.clicked.connect(self._start_lookup)
        wl_row.addWidget(self.lookup_btn)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_lookup)
        wl_row.addWidget(self.cancel_btn)

        wl_layout.addLayout(wl_row)

        self.lookup_result_label = QLabel("Supports MD5, SHA-1, SHA-256, SHA-512, SHA3, BLAKE2, and NTLM.")
        self.lookup_result_label.setObjectName("MutedLabel")
        self.lookup_result_label.setWordWrap(True)
        wl_layout.addWidget(self.lookup_result_label)

        root.addWidget(wl_group)

    def _set_status(self, msg: str) -> None:
        if self._status_callback is not None:
            self._status_callback(msg)

    def _identify_live(self, text: str) -> None:
        stripped = text.strip()
        self.length_label.setText(f"Length: {len(stripped)} chars")
        matches = identify_hash(stripped)
        self.table.setRowCount(len(matches))

        for row, match in enumerate(matches):
            self.table.setItem(row, 0, QTableWidgetItem(match.name))

            conf_item = QTableWidgetItem(match.confidence)
            if match.confidence == "High":
                conf_item.setForeground(QColor("#00FF9D"))
            elif match.confidence == "Medium":
                conf_item.setForeground(QColor("#38BDF8"))
            else:
                conf_item.setForeground(QColor("#8B949E"))
            self.table.setItem(row, 1, conf_item)

            self.table.setItem(row, 2, QTableWidgetItem(match.hashcat_mode or "—"))
            self.table.setItem(row, 3, QTableWidgetItem(match.john_format or "—"))
            self.table.setItem(row, 4, QTableWidgetItem(match.description))

    def _browse_wordlist(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select Wordlist File",
            str(Path.home()),
            "Wordlists (*.txt *.lst *.dic);;All Files (*)",
        )
        if selected:
            self.wordlist_input.setText(selected)

    def _start_lookup(self) -> None:
        target = self.hash_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Missing Hash", "Paste a hash string in the top box first.")
            return

        wl_path = Path(self.wordlist_input.text().strip())
        if not wl_path.is_file():
            QMessageBox.warning(self, "Wordlist Not Found", f"Wordlist file does not exist:\n{wl_path}")
            return

        self.lookup_btn.setEnabled(False)
        self.cancel_btn.setVisible(True)
        self.lookup_result_label.setStyleSheet("color: #8B949E;")
        self.lookup_result_label.setText(f"Searching {wl_path.name}...")
        self._set_status(f"Running wordlist lookup against {wl_path.name}...")

        worker = WordlistWorker(
            target_hash=target,
            wordlist_path=wl_path,
            algorithm=self.wl_algo_combo.currentText(),
        )
        worker.progress.connect(self._on_lookup_progress)
        self._thread, self._worker = start_worker(
            self,
            worker,
            on_finished=self._on_lookup_finished,
            on_error=self._on_lookup_error,
            on_cancelled=self._on_lookup_cancelled,
        )

    def _on_lookup_progress(self, attempts: int) -> None:
        self.lookup_result_label.setText(f"Tested {attempts:,} candidates...")

    def _on_lookup_finished(self, result: WordlistResult) -> None:
        self._reset_ui()
        if result.found:
            self.lookup_result_label.setStyleSheet("color: #00FF9D; font-weight: 700;")
            self.lookup_result_label.setText(
                f"MATCH FOUND ({result.algorithm}) after {result.attempts:,} entries: {result.plaintext}"
            )
            self._set_status(f"Wordlist match found ({result.algorithm})")
        else:
            self.lookup_result_label.setStyleSheet("color: #FF7B72;")
            self.lookup_result_label.setText(
                f"No match found across {result.attempts:,} wordlist entries (tested: {result.algorithm})."
            )
            self._set_status("Wordlist lookup completed with no match")

    def _on_lookup_error(self, message: str) -> None:
        self._reset_ui()
        self.lookup_result_label.setStyleSheet("color: #FF7B72;")
        self.lookup_result_label.setText(f"Error: {message}")
        QMessageBox.critical(self, "Wordlist Lookup Error", message)

    def _on_lookup_cancelled(self) -> None:
        self._reset_ui()
        self.lookup_result_label.setStyleSheet("color: #8B949E;")
        self.lookup_result_label.setText("Wordlist lookup cancelled.")

    def _cancel_lookup(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _reset_ui(self) -> None:
        self.lookup_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self._worker = None
        self._thread = None

    def stop_background_tasks(self) -> None:
        self._cancel_lookup()
