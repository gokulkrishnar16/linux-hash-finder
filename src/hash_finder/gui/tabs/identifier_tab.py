"""Hash Type Identifier and Local Wordlist Lookup tab."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt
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

from ...core.i18n import tr
from ...core.identifier import identify_hash
from ...core.wordlist import WORDLIST_ALGORITHMS, WordlistResult
from ..theme import monospace_font, set_widget_state, theme_color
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
        self.retranslate_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        root.addWidget(self.title_label)

        # Hash input + sample chips
        input_row = QHBoxLayout()
        self.hash_label = QLabel()
        input_row.addWidget(self.hash_label)
        self.hash_input = QLineEdit()
        self.hash_input.setFont(monospace_font(10))
        self.hash_input.textChanged.connect(self._identify_live)
        input_row.addWidget(self.hash_input, 1)

        self.clear_btn = QPushButton()
        self.clear_btn.clicked.connect(self.hash_input.clear)
        input_row.addWidget(self.clear_btn)
        root.addLayout(input_row)

        samples_row = QHBoxLayout()
        self.samples_label = QLabel()
        self.samples_label.setObjectName("MutedLabel")
        samples_row.addWidget(self.samples_label)
        for label, sample in _SAMPLE_HASHES.items():
            btn = QPushButton(label)
            btn.clicked.connect(lambda _c=False, s=sample: self.hash_input.setText(s))
            samples_row.addWidget(btn)
        samples_row.addStretch()
        self.length_label = QLabel()
        self.length_label.setObjectName("MutedLabel")
        samples_row.addWidget(self.length_label)
        root.addLayout(samples_row)

        # Identification table
        self.table = QTableWidget(0, 5)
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
        self.wl_group = QGroupBox()
        wl_layout = QVBoxLayout(self.wl_group)
        wl_layout.setSpacing(8)

        wl_row = QHBoxLayout()
        self.wl_label = QLabel()
        wl_row.addWidget(self.wl_label)
        default_wl = "/usr/share/wordlists/rockyou.txt" if os.name == "posix" else ""
        self.wordlist_input = QLineEdit(default_wl)
        self.wordlist_input.setFont(monospace_font(10))
        wl_row.addWidget(self.wordlist_input, 1)

        self.browse_wl_btn = QPushButton()
        self.browse_wl_btn.clicked.connect(self._browse_wordlist)
        wl_row.addWidget(self.browse_wl_btn)

        self.wl_algo_label = QLabel()
        wl_row.addWidget(self.wl_algo_label)
        self.wl_algo_combo = QComboBox()
        for algo in WORDLIST_ALGORITHMS:
            self.wl_algo_combo.addItem(algo, algo)
        wl_row.addWidget(self.wl_algo_combo)

        self.lookup_btn = QPushButton()
        self.lookup_btn.setObjectName("PrimaryButton")
        self.lookup_btn.clicked.connect(self._start_lookup)
        wl_row.addWidget(self.lookup_btn)

        self.cancel_btn = QPushButton()
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_lookup)
        wl_row.addWidget(self.cancel_btn)

        wl_layout.addLayout(wl_row)

        self.lookup_result_label = QLabel()
        self.lookup_result_label.setObjectName("MutedLabel")
        self.lookup_result_label.setWordWrap(True)
        wl_layout.addWidget(self.lookup_result_label)

        root.addWidget(self.wl_group)

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("id.title"))
        self.hash_label.setText(tr("id.hash_label"))
        self.hash_input.setPlaceholderText(tr("id.hash_placeholder"))
        self.clear_btn.setText(tr("common.clear"))
        self.samples_label.setText(tr("id.samples"))
        self.length_label.setText(tr("id.length", n=len(self.hash_input.text().strip())))
        self.table.setHorizontalHeaderLabels([
            tr("id.col_algo"),
            tr("id.col_conf"),
            tr("id.col_hashcat"),
            tr("id.col_john"),
            tr("id.col_desc"),
        ])
        self.wl_group.setTitle(tr("id.wl_group"))
        self.wl_label.setText(tr("id.wl_label"))
        self.wordlist_input.setPlaceholderText(tr("id.wl_placeholder"))
        self.browse_wl_btn.setText(tr("common.browse"))
        self.wl_algo_label.setText(tr("common.algorithm"))
        self.wl_algo_combo.setItemText(0, tr("common.auto"))
        self.lookup_btn.setText(tr("id.wl_run"))
        self.cancel_btn.setText(tr("common.cancel"))
        if self._worker is None:
            self.lookup_result_label.setText(tr("id.wl_hint"))

    def _set_status(self, msg: str) -> None:
        if self._status_callback is not None:
            self._status_callback(msg)

    def _identify_live(self, text: str) -> None:
        stripped = text.strip()
        self.length_label.setText(tr("id.length", n=len(stripped)))
        matches = identify_hash(stripped)
        self.table.setRowCount(len(matches))

        for row, match in enumerate(matches):
            self.table.setItem(row, 0, QTableWidgetItem(match.name))

            conf_item = QTableWidgetItem(match.confidence)
            if match.confidence == "High":
                kind = "success"
            elif match.confidence == "Medium":
                kind = "info"
            else:
                kind = "muted"
            conf_item.setData(Qt.ItemDataRole.UserRole, kind)
            conf_item.setForeground(theme_color(kind))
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
        set_widget_state(self.lookup_result_label, "statusKind", "muted")
        self.lookup_result_label.setText(f"Searching {wl_path.name}...")
        self._set_status(f"Running wordlist lookup against {wl_path.name}...")

        worker = WordlistWorker(
            target_hash=target,
            wordlist_path=wl_path,
            algorithm=self.wl_algo_combo.currentData() or "Auto",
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
            set_widget_state(self.lookup_result_label, "statusKind", "ok")
            self.lookup_result_label.setText(
                f"MATCH FOUND ({result.algorithm}) after {result.attempts:,} entries: {result.plaintext}"
            )
            self._set_status(f"Wordlist match found ({result.algorithm})")
        else:
            set_widget_state(self.lookup_result_label, "statusKind", "error")
            self.lookup_result_label.setText(
                f"No match found across {result.attempts:,} wordlist entries (tested: {result.algorithm})."
            )
            self._set_status("Wordlist lookup completed with no match")

    def _on_lookup_error(self, message: str) -> None:
        self._reset_ui()
        set_widget_state(self.lookup_result_label, "statusKind", "error")
        self.lookup_result_label.setText(f"Error: {message}")
        QMessageBox.critical(self, "Wordlist Lookup Error", message)

    def _on_lookup_cancelled(self) -> None:
        self._reset_ui()
        set_widget_state(self.lookup_result_label, "statusKind", "muted")
        self.lookup_result_label.setText("Wordlist lookup cancelled.")

    def apply_theme(self) -> None:
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 1)
            if item is not None:
                kind = item.data(Qt.ItemDataRole.UserRole) or "muted"
                item.setForeground(theme_color(str(kind)))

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
