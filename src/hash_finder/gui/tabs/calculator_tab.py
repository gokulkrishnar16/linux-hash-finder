"""File & Text Hash Calculator and Checksum Verifier tab."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.hasher import (
    SUPPORTED_ALGORITHMS,
    compute_text_hashes,
    format_size,
    normalize_hash,
    parse_checksum_file,
    verify_hash,
)
from ..theme import monospace_font
from ..workers import FileHashWorker, start_worker


class _DropZoneFrame(QFrame):
    """Drag-and-drop file target frame."""

    def __init__(self, on_files_dropped) -> None:
        super().__init__()
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setProperty("dragActive", False)
        self._on_files_dropped = on_files_dropped

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile() and Path(url.toLocalFile()).is_file():
                    event.acceptProposedAction()
                    self.setProperty("dragActive", True)
                    self.style().unpolish(self)
                    self.style().polish(self)
                    return
        event.ignore()

    def dragLeaveEvent(self, event) -> None:
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)
        files = [
            Path(url.toLocalFile())
            for url in event.mimeData().urls()
            if url.isLocalFile() and Path(url.toLocalFile()).is_file()
        ]
        if files:
            self._on_files_dropped(files)
            event.acceptProposedAction()


class CalculatorTab(QWidget):
    """Compute multiple hashes for files or text and verify expected checksums."""

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._thread = None
        self._worker = None
        self._current_file: Path | None = None
        self._current_digests: dict[str, str] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        # Header + mode switcher
        header = QHBoxLayout()
        title = QLabel("Hash Calculator & Checksum Verifier")
        title.setObjectName("SectionTitle")
        header.addWidget(title)
        header.addStretch()

        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["File Mode", "Text Mode"])
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        header.addWidget(QLabel("Input:"))
        header.addWidget(self.mode_combo)

        self.uppercase_cb = QCheckBox("Uppercase")
        self.uppercase_cb.toggled.connect(self._refresh_table)
        header.addWidget(self.uppercase_cb)
        root.addLayout(header)

        # Input stack (0 = File, 1 = Text)
        self.input_stack = QStackedWidget()

        # File page
        file_page = QWidget()
        file_layout = QVBoxLayout(file_page)
        file_layout.setContentsMargins(0, 0, 0, 0)
        file_layout.setSpacing(8)

        self.drop_zone = _DropZoneFrame(self.load_files)
        drop_layout = QHBoxLayout(self.drop_zone)
        drop_layout.setContentsMargins(16, 14, 16, 14)

        info_col = QVBoxLayout()
        self.file_title_label = QLabel("Drop a file here or click Browse to compute hashes")
        self.file_title_label.setStyleSheet("font-weight: 600; font-size: 14px;")
        self.file_meta_label = QLabel("Supports large ISOs, binaries, archives (streaming 256 KiB buffer)")
        self.file_meta_label.setObjectName("MutedLabel")
        info_col.addWidget(self.file_title_label)
        info_col.addWidget(self.file_meta_label)
        drop_layout.addLayout(info_col, 1)

        self.browse_btn = QPushButton("Browse File...")
        self.browse_btn.setObjectName("PrimaryButton")
        self.browse_btn.clicked.connect(self._browse_file)
        drop_layout.addWidget(self.browse_btn)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_hashing)
        drop_layout.addWidget(self.cancel_btn)

        file_layout.addWidget(self.drop_zone)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        file_layout.addWidget(self.progress_bar)

        self.input_stack.addWidget(file_page)

        # Text page
        text_page = QWidget()
        text_layout = QVBoxLayout(text_page)
        text_layout.setContentsMargins(0, 0, 0, 0)
        self.text_input = QPlainTextEdit()
        self.text_input.setPlaceholderText("Type or paste text to hash live (UTF-8)...")
        self.text_input.setMaximumHeight(110)
        self.text_input.setFont(monospace_font(10))
        self.text_input.textChanged.connect(self._compute_text_live)
        text_layout.addWidget(self.text_input)
        self.input_stack.addWidget(text_page)

        root.addWidget(self.input_stack)

        # Hash results table
        self.table = QTableWidget(len(SUPPORTED_ALGORITHMS), 3)
        self.table.setHorizontalHeaderLabels(["Algorithm", "Digest", "Action"])
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)

        for row, algo in enumerate(SUPPORTED_ALGORITHMS):
            algo_item = QTableWidgetItem(algo)
            algo_item.setFlags(algo_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table.setItem(row, 0, algo_item)

            digest_item = QTableWidgetItem("—")
            digest_item.setFont(monospace_font(10))
            self.table.setItem(row, 1, digest_item)

            copy_btn = QPushButton("Copy")
            copy_btn.clicked.connect(lambda _checked=False, a=algo: self._copy_digest(a))
            self.table.setCellWidget(row, 2, copy_btn)

        root.addWidget(self.table, 1)

        # Verification box
        verify_group = QGroupBox("Verify Against Expected Checksum")
        verify_layout = QHBoxLayout(verify_group)
        verify_layout.setSpacing(8)

        self.expected_input = QLineEdit()
        self.expected_input.setFont(monospace_font(10))
        self.expected_input.setPlaceholderText("Paste expected MD5 / SHA-1 / SHA-256 / SHA-512 / BLAKE2 hash...")
        self.expected_input.textChanged.connect(self._update_verification)
        verify_layout.addWidget(self.expected_input, 1)

        load_sums_btn = QPushButton("Load Checksum File")
        load_sums_btn.clicked.connect(self._load_checksum_file)
        verify_layout.addWidget(load_sums_btn)

        export_btn = QPushButton("Export All")
        export_btn.clicked.connect(self._export_hashes)
        verify_layout.addWidget(export_btn)

        self.verify_badge = QLabel("Waiting for input")
        self.verify_badge.setMinimumWidth(160)
        self.verify_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.verify_badge.setStyleSheet(
            "padding: 6px 10px; border-radius: 6px; background: #21262D; color: #8B949E; font-weight: 700;"
        )
        verify_layout.addWidget(self.verify_badge)

        root.addWidget(verify_group)

    def _set_status(self, message: str) -> None:
        if self._status_callback is not None:
            self._status_callback(message)

    def _on_mode_changed(self, index: int) -> None:
        self.input_stack.setCurrentIndex(index)
        if index == 1:
            self._compute_text_live()
        elif self._current_file is not None and self._current_file.is_file():
            self.load_files([self._current_file])
        else:
            self._current_digests = {}
            self._refresh_table()

    def _browse_file(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select File to Hash",
            str(self._current_file.parent if self._current_file else Path.home()),
        )
        if selected:
            self.load_files([Path(selected)])

    def load_files(self, files: list[Path]) -> None:
        """Load and hash the first selected file in a background thread."""
        if not files:
            return
        target = files[0]
        if not target.is_file():
            return

        if self.mode_combo.currentIndex() != 0:
            self.mode_combo.setCurrentIndex(0)

        self._cancel_hashing()
        self._current_file = target
        size = target.stat().st_size
        self.file_title_label.setText(target.name)
        self.file_meta_label.setText(f"{target}  ({format_size(size)})")

        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.browse_btn.setEnabled(False)
        self.cancel_btn.setVisible(True)
        self._set_status(f"Hashing {target.name}...")

        worker = FileHashWorker([target])
        worker.progress.connect(self._on_hash_progress)
        self._thread, self._worker = start_worker(
            self,
            worker,
            on_finished=self._on_hash_finished,
            on_error=self._on_hash_error,
            on_cancelled=self._on_hash_cancelled,
        )

    def _on_hash_progress(self, done: int, total: int, _path: str) -> None:
        if total > 0:
            self.progress_bar.setValue(int((done / total) * 100))
        else:
            self.progress_bar.setValue(100)

    def _on_hash_finished(self, results: list[tuple[Path, int, dict[str, str]]]) -> None:
        self._reset_worker_ui()
        if results:
            _, _, digests = results[0]
            self._current_digests = digests
            self._refresh_table()
            self._set_status(f"Computed {len(digests)} hashes for {self._current_file.name}")

    def _on_hash_error(self, message: str) -> None:
        self._reset_worker_ui()
        self._set_status(f"Error: {message}")
        QMessageBox.critical(self, "Hashing Error", message)

    def _on_hash_cancelled(self) -> None:
        self._reset_worker_ui()
        self._set_status("Hashing cancelled")

    def _cancel_hashing(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _reset_worker_ui(self) -> None:
        self.progress_bar.setVisible(False)
        self.browse_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self._worker = None
        self._thread = None

    def _compute_text_live(self) -> None:
        text = self.text_input.toPlainText()
        if not text:
            self._current_digests = {}
        else:
            self._current_digests = compute_text_hashes(text)
        self._refresh_table()

    def _refresh_table(self) -> None:
        upper = self.uppercase_cb.isChecked()
        for row, algo in enumerate(SUPPORTED_ALGORITHMS):
            digest = self._current_digests.get(algo, "")
            display = digest.upper() if (digest and upper) else (digest or "—")
            self.table.item(row, 1).setText(display)
        self._update_verification()

    def _copy_digest(self, algo: str) -> None:
        digest = self._current_digests.get(algo)
        if not digest:
            return
        value = digest.upper() if self.uppercase_cb.isChecked() else digest
        QApplication.clipboard().setText(value)
        self._set_status(f"Copied {algo} digest to clipboard")

    def _update_verification(self) -> None:
        expected = normalize_hash(self.expected_input.text())
        if not expected or not self._current_digests:
            self.verify_badge.setText("Waiting for input")
            self.verify_badge.setStyleSheet(
                "padding: 6px 10px; border-radius: 6px; background: #21262D; color: #8B949E; font-weight: 700;"
            )
            return

        matched_algos = [
            algo
            for algo, digest in self._current_digests.items()
            if verify_hash(digest, expected)
        ]
        if matched_algos:
            self.verify_badge.setText(f"MATCH ({', '.join(matched_algos)})")
            self.verify_badge.setStyleSheet(
                "padding: 6px 10px; border-radius: 6px; background: #0E3A2A; color: #00FF9D; "
                "border: 1px solid #00FF9D; font-weight: 700;"
            )
        else:
            self.verify_badge.setText("MISMATCH")
            self.verify_badge.setStyleSheet(
                "padding: 6px 10px; border-radius: 6px; background: #3D1A1E; color: #FF7B72; "
                "border: 1px solid #F85149; font-weight: 700;"
            )

    def _load_checksum_file(self) -> None:
        start_dir = str(self._current_file.parent if self._current_file else Path.home())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Checksum File",
            start_dir,
            "Checksum Files (*.sha256 *.sha512 *.md5 *.sha1 *.txt *SUMS*);;All Files (*)",
        )
        if not file_path:
            return
        checksum_path = Path(file_path)
        if checksum_path.stat().st_size > 5 * 1024 * 1024:
            QMessageBox.warning(
                self,
                "File Too Large",
                "Checksum manifest files larger than 5 MiB are not supported.",
            )
            return
        content = checksum_path.read_text(encoding="utf-8", errors="ignore")
        entries = parse_checksum_file(content)
        if not entries:
            QMessageBox.warning(self, "No Checksums Found", "Could not parse any checksum lines in that file.")
            return

        chosen = entries[0]
        if self._current_file is not None:
            for entry in entries:
                if Path(entry.filename).name == self._current_file.name:
                    chosen = entry
                    break
        self.expected_input.setText(chosen.digest)
        self._set_status(f"Loaded expected checksum for {chosen.filename}")

    def _export_hashes(self) -> None:
        if not self._current_digests:
            QMessageBox.information(self, "Nothing to Export", "Compute hashes for a file or text first.")
            return
        default_name = f"{self._current_file.name}.hashes.txt" if self._current_file else "text_hashes.txt"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Hashes",
            str(Path.home() / default_name),
            "Text Files (*.txt);;All Files (*)",
        )
        if not out_path:
            return

        upper = self.uppercase_cb.isChecked()
        lines = []
        if self._current_file is not None:
            lines.append(f"File: {self._current_file}")
            lines.append("")
        for algo in SUPPORTED_ALGORITHMS:
            val = self._current_digests.get(algo, "")
            if upper:
                val = val.upper()
            lines.append(f"{algo:10s}: {val}")
        Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._set_status(f"Exported hashes to {out_path}")

    def stop_background_tasks(self) -> None:
        self._cancel_hashing()
