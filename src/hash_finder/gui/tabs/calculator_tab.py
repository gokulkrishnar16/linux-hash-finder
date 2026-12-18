"""File, Text, HMAC, and Batch/Manifest Hash Calculator & Verifier tab."""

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

from ...core.gpg import verify_gpg_signature
from ...core.hasher import (
    SUPPORTED_ALGORITHMS,
    ManifestVerificationEntry,
    compute_text_hashes,
    compute_text_hmacs,
    format_size,
    normalize_hash,
    parse_checksum_file,
    verify_hash,
)
from ...core.i18n import tr
from ...core.scanner import DEFAULT_EXCLUDED_DIRS, SearchProgress
from ..theme import monospace_font, set_widget_state, theme_color
from ..workers import FileHashWorker, FolderHashWorker, ManifestVerifyWorker, start_worker


class _DropZoneFrame(QFrame):
    """Drag-and-drop target frame supporting files or directories."""

    def __init__(self, on_paths_dropped) -> None:
        super().__init__()
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setProperty("dragActive", False)
        self._on_paths_dropped = on_paths_dropped

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile() and Path(url.toLocalFile()).exists():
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
        paths = [
            Path(url.toLocalFile())
            for url in event.mimeData().urls()
            if url.isLocalFile() and Path(url.toLocalFile()).exists()
        ]
        if paths:
            self._on_paths_dropped(paths)
            event.acceptProposedAction()


class CalculatorTab(QWidget):
    """Compute file/text/HMAC hashes, verify checksums, and verify folder manifests."""

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._thread = None
        self._worker = None
        self._current_file: Path | None = None
        self._current_digests: dict[str, str] = {}
        self._batch_manifest_entries: list[tuple[str, str]] = []
        self._batch_algorithm: str = "SHA-256"
        self._build_ui()
        self.retranslate_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        # Header + mode switcher
        header = QHBoxLayout()
        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        header.addWidget(self.title_label)
        header.addStretch()

        self.input_label = QLabel()
        header.addWidget(self.input_label)
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["", "", ""])
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        header.addWidget(self.mode_combo)

        self.uppercase_cb = QCheckBox()
        self.uppercase_cb.toggled.connect(self._refresh_table)
        header.addWidget(self.uppercase_cb)
        root.addLayout(header)

        # HMAC optional key row (used in File & Text modes)
        self.hmac_row_widget = QWidget()
        hmac_row = QHBoxLayout(self.hmac_row_widget)
        hmac_row.setContentsMargins(0, 0, 0, 0)
        hmac_row.setSpacing(8)

        self.hmac_cb = QCheckBox()
        self.hmac_cb.toggled.connect(self._on_hmac_toggled)
        hmac_row.addWidget(self.hmac_cb)

        self.hmac_key_input = QLineEdit()
        self.hmac_key_input.setFont(monospace_font(10))
        self.hmac_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.hmac_key_input.setEnabled(False)
        self.hmac_key_input.textChanged.connect(self._on_hmac_key_changed)
        hmac_row.addWidget(self.hmac_key_input, 1)

        self.hmac_show_cb = QCheckBox()
        self.hmac_show_cb.setEnabled(False)
        self.hmac_show_cb.toggled.connect(self._on_hmac_show_toggled)
        hmac_row.addWidget(self.hmac_show_cb)
        root.addWidget(self.hmac_row_widget)

        # Input stack (0 = File, 1 = Text, 2 = Batch/Manifest)
        self.input_stack = QStackedWidget()

        # Page 0: File
        file_page = QWidget()
        file_layout = QVBoxLayout(file_page)
        file_layout.setContentsMargins(0, 0, 0, 0)
        file_layout.setSpacing(8)

        self.drop_zone = _DropZoneFrame(self._handle_dropped_paths)
        drop_layout = QHBoxLayout(self.drop_zone)
        drop_layout.setContentsMargins(16, 14, 16, 14)

        info_col = QVBoxLayout()
        self.file_title_label = QLabel()
        self.file_title_label.setObjectName("FileTitleLabel")
        self.file_meta_label = QLabel()
        self.file_meta_label.setObjectName("MutedLabel")
        info_col.addWidget(self.file_title_label)
        info_col.addWidget(self.file_meta_label)
        drop_layout.addLayout(info_col, 1)

        self.browse_btn = QPushButton()
        self.browse_btn.setObjectName("PrimaryButton")
        self.browse_btn.clicked.connect(self._browse_file)
        drop_layout.addWidget(self.browse_btn)

        self.cancel_btn = QPushButton()
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_active_worker)
        drop_layout.addWidget(self.cancel_btn)

        file_layout.addWidget(self.drop_zone)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        file_layout.addWidget(self.progress_bar)
        self.input_stack.addWidget(file_page)

        # Page 1: Text
        text_page = QWidget()
        text_layout = QVBoxLayout(text_page)
        text_layout.setContentsMargins(0, 0, 0, 0)
        self.text_input = QPlainTextEdit()
        self.text_input.setMaximumHeight(110)
        self.text_input.setFont(monospace_font(10))
        self.text_input.textChanged.connect(self._compute_text_live)
        text_layout.addWidget(self.text_input)
        self.input_stack.addWidget(text_page)

        # Page 2: Batch / Manifest controls
        batch_page = QWidget()
        batch_ctrl_layout = QVBoxLayout(batch_page)
        batch_ctrl_layout.setContentsMargins(0, 0, 0, 0)
        batch_ctrl_layout.setSpacing(8)

        batch_dir_row = QHBoxLayout()
        self.batch_folder_label = QLabel()
        batch_dir_row.addWidget(self.batch_folder_label)
        self.batch_dir_input = QLineEdit(str(Path.home()))
        self.batch_dir_input.setFont(monospace_font(10))
        batch_dir_row.addWidget(self.batch_dir_input, 1)

        self.batch_browse_btn = QPushButton()
        self.batch_browse_btn.clicked.connect(self._browse_batch_dir)
        batch_dir_row.addWidget(self.batch_browse_btn)

        self.batch_algo_label = QLabel()
        batch_dir_row.addWidget(self.batch_algo_label)
        self.batch_algo_combo = QComboBox()
        self.batch_algo_combo.addItems(["SHA-256", "BLAKE2b", "SHA-512", "MD5", "SHA-1"])
        batch_dir_row.addWidget(self.batch_algo_combo)
        batch_ctrl_layout.addLayout(batch_dir_row)

        batch_btn_row = QHBoxLayout()
        self.batch_recursive_cb = QCheckBox()
        self.batch_recursive_cb.setChecked(True)
        batch_btn_row.addWidget(self.batch_recursive_cb)
        self.batch_skip_dev_cb = QCheckBox()
        self.batch_skip_dev_cb.setChecked(True)
        batch_btn_row.addWidget(self.batch_skip_dev_cb)
        batch_btn_row.addStretch()

        self.batch_hash_btn = QPushButton()
        self.batch_hash_btn.setObjectName("PrimaryButton")
        self.batch_hash_btn.clicked.connect(self._start_batch_folder_hash)
        batch_btn_row.addWidget(self.batch_hash_btn)

        self.batch_verify_btn = QPushButton()
        self.batch_verify_btn.clicked.connect(self._start_manifest_verify)
        batch_btn_row.addWidget(self.batch_verify_btn)

        self.batch_export_btn = QPushButton()
        self.batch_export_btn.clicked.connect(self._export_batch_manifest)
        batch_btn_row.addWidget(self.batch_export_btn)

        self.batch_cancel_btn = QPushButton()
        self.batch_cancel_btn.setObjectName("DangerButton")
        self.batch_cancel_btn.setVisible(False)
        self.batch_cancel_btn.clicked.connect(self._cancel_active_worker)
        batch_btn_row.addWidget(self.batch_cancel_btn)
        batch_ctrl_layout.addLayout(batch_btn_row)

        self.batch_progress_bar = QProgressBar()
        self.batch_progress_bar.setVisible(False)
        batch_ctrl_layout.addWidget(self.batch_progress_bar)

        self.batch_status_label = QLabel()
        self.batch_status_label.setObjectName("MutedLabel")
        batch_ctrl_layout.addWidget(self.batch_status_label)

        self.input_stack.addWidget(batch_page)
        root.addWidget(self.input_stack)

        # Output stack (0 = single digest table + verify bar, 1 = batch manifest table)
        self.output_stack = QStackedWidget()

        # Single output page
        single_out = QWidget()
        single_layout = QVBoxLayout(single_out)
        single_layout.setContentsMargins(0, 0, 0, 0)
        single_layout.setSpacing(10)

        self.table = QTableWidget(len(SUPPORTED_ALGORITHMS), 3)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)

        self._copy_buttons: list[QPushButton] = []
        for row, algo in enumerate(SUPPORTED_ALGORITHMS):
            algo_item = QTableWidgetItem(algo)
            algo_item.setFlags(algo_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table.setItem(row, 0, algo_item)

            digest_item = QTableWidgetItem("—")
            digest_item.setFont(monospace_font(10))
            self.table.setItem(row, 1, digest_item)

            copy_btn = QPushButton()
            copy_btn.clicked.connect(lambda _checked=False, a=algo: self._copy_digest(a))
            self._copy_buttons.append(copy_btn)
            self.table.setCellWidget(row, 2, copy_btn)

        single_layout.addWidget(self.table, 1)

        # Verification box
        self.verify_group = QGroupBox()
        verify_layout = QHBoxLayout(self.verify_group)
        verify_layout.setSpacing(8)

        self.expected_input = QLineEdit()
        self.expected_input.setFont(monospace_font(10))
        self.expected_input.textChanged.connect(self._update_verification)
        verify_layout.addWidget(self.expected_input, 1)

        self.load_sums_btn = QPushButton()
        self.load_sums_btn.clicked.connect(self._load_checksum_file)
        verify_layout.addWidget(self.load_sums_btn)

        self.verify_gpg_btn = QPushButton()
        self.verify_gpg_btn.clicked.connect(self._verify_gpg_signature)
        verify_layout.addWidget(self.verify_gpg_btn)

        self.export_btn = QPushButton()
        self.export_btn.clicked.connect(self._export_hashes)
        verify_layout.addWidget(self.export_btn)

        self.verify_badge = QLabel()
        self.verify_badge.setObjectName("VerifyBadge")
        self.verify_badge.setMinimumWidth(160)
        self.verify_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        verify_layout.addWidget(self.verify_badge)

        single_layout.addWidget(self.verify_group)
        self.output_stack.addWidget(single_out)

        # Batch output page
        batch_out = QWidget()
        batch_out_layout = QVBoxLayout(batch_out)
        batch_out_layout.setContentsMargins(0, 0, 0, 0)
        self.batch_table = QTableWidget(0, 4)
        self.batch_table.setAlternatingRowColors(True)
        self.batch_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.batch_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.batch_table.verticalHeader().setVisible(False)
        self.batch_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.batch_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.batch_table.setColumnWidth(1, 260)
        self.batch_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.batch_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        batch_out_layout.addWidget(self.batch_table, 1)
        self.output_stack.addWidget(batch_out)

        root.addWidget(self.output_stack, 1)

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("calc.title"))
        self.input_label.setText(tr("calc.input_label"))

        idx = self.mode_combo.currentIndex()
        self.mode_combo.blockSignals(True)
        self.mode_combo.setItemText(0, tr("calc.mode_file"))
        self.mode_combo.setItemText(1, tr("calc.mode_text"))
        self.mode_combo.setItemText(2, tr("calc.mode_batch"))
        self.mode_combo.setCurrentIndex(max(0, idx))
        self.mode_combo.blockSignals(True if False else False)

        self.uppercase_cb.setText(tr("calc.uppercase"))
        self.hmac_cb.setText(tr("calc.hmac_enable"))
        self.hmac_key_input.setPlaceholderText(tr("calc.hmac_placeholder"))
        self.hmac_show_cb.setText(tr("calc.hmac_show"))

        if self._current_file is None:
            self.file_title_label.setText(tr("calc.drop_title"))
            self.file_meta_label.setText(tr("calc.drop_meta"))
        self.browse_btn.setText(tr("calc.browse_file"))
        self.cancel_btn.setText(tr("common.cancel"))
        self.text_input.setPlaceholderText(tr("calc.text_placeholder"))

        self.batch_folder_label.setText(tr("calc.batch_folder"))
        self.batch_browse_btn.setText(tr("common.browse"))
        self.batch_algo_label.setText(tr("common.algorithm"))
        self.batch_recursive_cb.setText(tr("common.recursive"))
        self.batch_skip_dev_cb.setText(tr("common.skip_dev_dirs"))
        self.batch_hash_btn.setText(tr("calc.batch_hash_folder"))
        self.batch_verify_btn.setText(tr("calc.batch_verify_manifest"))
        self.batch_export_btn.setText(tr("calc.batch_export_manifest"))
        self.batch_cancel_btn.setText(tr("common.cancel"))
        if not self._batch_manifest_entries and self.batch_table.rowCount() == 0:
            self.batch_status_label.setText(tr("calc.batch_ready"))

        self.table.setHorizontalHeaderLabels([
            tr("calc.col_algo"),
            tr("calc.col_digest"),
            tr("calc.col_action"),
        ])
        for btn in self._copy_buttons:
            btn.setText(tr("common.copy"))

        self.batch_table.setHorizontalHeaderLabels([
            tr("calc.batch_col_status"),
            tr("calc.batch_col_file"),
            tr("calc.batch_col_algo"),
            tr("calc.batch_col_digest"),
        ])

        self.verify_group.setTitle(tr("calc.verify_group"))
        self.expected_input.setPlaceholderText(tr("calc.expected_placeholder"))
        self.load_sums_btn.setText(tr("calc.load_checksum"))
        self.verify_gpg_btn.setText(tr("calc.verify_gpg"))
        self.export_btn.setText(tr("calc.export_all"))
        self._refresh_table()

    def _set_status(self, message: str) -> None:
        if self._status_callback is not None:
            self._status_callback(message)

    def _active_hmac_key(self) -> str | None:
        if self.hmac_cb.isChecked():
            return self.hmac_key_input.text()
        return None

    def _on_hmac_toggled(self, checked: bool) -> None:
        self.hmac_key_input.setEnabled(checked)
        self.hmac_show_cb.setEnabled(checked)
        self._recompute_active_single()

    def _on_hmac_key_changed(self) -> None:
        if self.hmac_cb.isChecked():
            self._recompute_active_single()

    def _on_hmac_show_toggled(self, checked: bool) -> None:
        self.hmac_key_input.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )

    def _recompute_active_single(self) -> None:
        idx = self.mode_combo.currentIndex()
        if idx == 1:
            self._compute_text_live()
        elif idx == 0 and self._current_file is not None and self._current_file.is_file():
            self.load_files([self._current_file])

    def _on_mode_changed(self, index: int) -> None:
        self.input_stack.setCurrentIndex(index)
        self.hmac_row_widget.setVisible(index in (0, 1))
        self.output_stack.setCurrentIndex(1 if index == 2 else 0)
        if index == 1:
            self._compute_text_live()
        elif index == 0:
            if self._current_file is not None and self._current_file.is_file():
                self.load_files([self._current_file])
            else:
                self._current_digests = {}
                self._refresh_table()

    def _handle_dropped_paths(self, paths: list[Path]) -> None:
        if not paths:
            return
        first = paths[0]
        if first.is_dir():
            self.batch_dir_input.setText(str(first))
            self.mode_combo.setCurrentIndex(2)
            self._start_batch_folder_hash()
        else:
            self.load_files([first])

    def _browse_file(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            tr("calc.browse_file"),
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

        self._cancel_active_worker()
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

        worker = FileHashWorker([target], hmac_key=self._active_hmac_key())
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
            if self._current_file is not None:
                self._set_status(f"Computed {len(digests)} hashes for {self._current_file.name}")

    def _on_hash_error(self, message: str) -> None:
        self._reset_worker_ui()
        self._set_status(f"Error: {message}")
        QMessageBox.critical(self, "Hashing Error", message)

    def _on_hash_cancelled(self) -> None:
        self._reset_worker_ui()
        self._set_status("Hashing cancelled")

    def _cancel_active_worker(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _reset_worker_ui(self) -> None:
        self.progress_bar.setVisible(False)
        self.browse_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self.batch_progress_bar.setVisible(False)
        self.batch_hash_btn.setEnabled(True)
        self.batch_verify_btn.setEnabled(True)
        self.batch_cancel_btn.setVisible(False)
        self._worker = None
        self._thread = None

    def _compute_text_live(self) -> None:
        text = self.text_input.toPlainText()
        if not text:
            self._current_digests = {}
        else:
            hmac_key = self._active_hmac_key()
            if hmac_key is not None:
                self._current_digests = compute_text_hmacs(text, hmac_key)
            else:
                self._current_digests = compute_text_hashes(text)
        self._refresh_table()

    def _refresh_table(self) -> None:
        upper = self.uppercase_cb.isChecked()
        hmac_active = self.hmac_cb.isChecked()
        for row, algo in enumerate(SUPPORTED_ALGORITHMS):
            self.table.item(row, 0).setText(f"HMAC-{algo}" if (hmac_active and algo != "CRC32") else algo)
            if hmac_active and algo == "CRC32" and self._current_digests:
                display = tr("calc.hmac_na")
            else:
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
            self.verify_badge.setText(tr("common.waiting_input"))
            set_widget_state(self.verify_badge, "badgeState", "idle")
            return

        matched_algos = [
            algo
            for algo, digest in self._current_digests.items()
            if verify_hash(digest, expected)
        ]
        if matched_algos:
            self.verify_badge.setText(tr("calc.match", algos=", ".join(matched_algos)))
            set_widget_state(self.verify_badge, "badgeState", "match")
        else:
            self.verify_badge.setText(tr("calc.mismatch"))
            set_widget_state(self.verify_badge, "badgeState", "mismatch")

    def _load_checksum_file(self) -> None:
        start_dir = str(self._current_file.parent if self._current_file else Path.home())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("calc.load_checksum"),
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

    def _verify_gpg_signature(self) -> None:
        start_dir = str(self._current_file.parent if self._current_file else Path.home())
        sig_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("calc.verify_gpg"),
            start_dir,
            "PGP/GPG Signatures (*.sig *.asc *.gpg);;All Files (*)",
        )
        if not sig_path:
            return
        try:
            result = verify_gpg_signature(sig_path, target_path=self._current_file)
        except Exception as exc:
            QMessageBox.critical(self, "GPG Verification Error", str(exc))
            return

        self._set_status(f"GPG [{result.status}]: {result.summary}")
        if result.valid:
            fp_line = f"\nFingerprint: {result.fingerprint}" if result.fingerprint else ""
            QMessageBox.information(
                self,
                "GPG Signature Valid",
                f"{result.summary}{fp_line}",
            )
        else:
            QMessageBox.warning(
                self,
                f"GPG Verification ({result.status})",
                result.summary,
            )

    def _export_hashes(self) -> None:
        if not self._current_digests:
            QMessageBox.information(self, "Nothing to Export", "Compute hashes for a file or text first.")
            return
        default_name = f"{self._current_file.name}.hashes.txt" if self._current_file else "text_hashes.txt"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            tr("calc.export_all"),
            str(Path.home() / default_name),
            "Text Files (*.txt);;All Files (*)",
        )
        if not out_path:
            return

        upper = self.uppercase_cb.isChecked()
        hmac_active = self.hmac_cb.isChecked()
        lines = []
        if self._current_file is not None:
            lines.append(f"File: {self._current_file}")
            lines.append("")
        for algo in SUPPORTED_ALGORITHMS:
            if hmac_active and algo == "CRC32":
                continue
            val = self._current_digests.get(algo, "")
            if upper:
                val = val.upper()
            label = f"HMAC-{algo}" if hmac_active else algo
            lines.append(f"{label:14s}: {val}")
        Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._set_status(f"Exported hashes to {out_path}")

    # --- Batch / Manifest mode ---

    def _browse_batch_dir(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, tr("common.directory"), self.batch_dir_input.text())
        if selected:
            self.batch_dir_input.setText(selected)

    def _start_batch_folder_hash(self) -> None:
        folder = Path(self.batch_dir_input.text().strip())
        if not folder.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Please select a valid folder.")
            return

        self._cancel_active_worker()
        self._batch_manifest_entries = []
        self._batch_algorithm = self.batch_algo_combo.currentText()
        self.batch_table.setRowCount(0)
        self.batch_hash_btn.setEnabled(False)
        self.batch_verify_btn.setEnabled(False)
        self.batch_cancel_btn.setVisible(True)
        self.batch_progress_bar.setVisible(True)
        self.batch_progress_bar.setRange(0, 0)
        self.batch_status_label.setText("Indexing folder...")

        worker = FolderHashWorker(
            root=folder,
            algorithm=self._batch_algorithm,
            recursive=self.batch_recursive_cb.isChecked(),
            exclude_dirs=DEFAULT_EXCLUDED_DIRS if self.batch_skip_dev_cb.isChecked() else (),
        )
        worker.progress.connect(self._on_batch_folder_progress)
        self._thread, self._worker = start_worker(
            self,
            worker,
            on_finished=self._on_batch_folder_finished,
            on_error=self._on_hash_error,
            on_cancelled=self._on_batch_cancelled,
        )

    def _on_batch_folder_progress(self, snap: SearchProgress) -> None:
        if snap.total_files > 0:
            self.batch_progress_bar.setRange(0, snap.total_files)
            self.batch_progress_bar.setValue(snap.files_scanned)
            self.batch_status_label.setText(
                f"{snap.stage} ({snap.files_scanned}/{snap.total_files}) - {snap.current_path}"
            )

    def _on_batch_folder_finished(self, payload: tuple[str, list[tuple[str, str]], list[str]]) -> None:
        self._reset_worker_ui()
        algo, entries, errors = payload
        self._batch_algorithm = algo
        self._batch_manifest_entries = entries
        self.batch_table.setRowCount(len(entries))

        for row, (rel_path, digest) in enumerate(entries):
            status_item = QTableWidgetItem("HASHED")
            status_item.setData(Qt.ItemDataRole.UserRole, "success")
            status_item.setForeground(theme_color("success"))
            self.batch_table.setItem(row, 0, status_item)

            file_item = QTableWidgetItem(rel_path)
            file_item.setFont(monospace_font(9))
            self.batch_table.setItem(row, 1, file_item)

            self.batch_table.setItem(row, 2, QTableWidgetItem(algo))

            digest_item = QTableWidgetItem(digest)
            digest_item.setFont(monospace_font(9))
            self.batch_table.setItem(row, 3, digest_item)

        err_note = f" ({len(errors)} skipped)" if errors else ""
        msg = f"Hashed {len(entries)} file(s) using {algo}{err_note}."
        self.batch_status_label.setText(msg)
        self._set_status(msg)

    def _start_manifest_verify(self) -> None:
        folder = Path(self.batch_dir_input.text().strip())
        if not folder.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Select the base folder containing the files to verify.")
            return

        manifest_file, _ = QFileDialog.getOpenFileName(
            self,
            tr("calc.batch_verify_manifest"),
            str(folder),
            "Checksum Manifests (*.sha256 *.sha512 *.md5 *.sha1 *.txt *SUMS*);;All Files (*)",
        )
        if not manifest_file:
            return
        manifest_path = Path(manifest_file)
        if manifest_path.stat().st_size > 5 * 1024 * 1024:
            QMessageBox.warning(self, "File Too Large", "Manifest files larger than 5 MiB are not supported.")
            return

        content = manifest_path.read_text(encoding="utf-8", errors="ignore")
        if not parse_checksum_file(content):
            QMessageBox.warning(self, "No Checksums Found", "Could not parse any checksum entries in that file.")
            return

        self._cancel_active_worker()
        self._batch_manifest_entries = []
        self.batch_table.setRowCount(0)
        self.batch_hash_btn.setEnabled(False)
        self.batch_verify_btn.setEnabled(False)
        self.batch_cancel_btn.setVisible(True)
        self.batch_progress_bar.setVisible(True)
        self.batch_progress_bar.setRange(0, 0)
        self.batch_status_label.setText(f"Verifying {manifest_path.name}...")

        worker = ManifestVerifyWorker(
            base_dir=folder,
            manifest_text=content,
            default_algorithm=self.batch_algo_combo.currentText(),
        )
        worker.progress.connect(self._on_manifest_progress)
        self._thread, self._worker = start_worker(
            self,
            worker,
            on_finished=self._on_manifest_finished,
            on_error=self._on_hash_error,
            on_cancelled=self._on_batch_cancelled,
        )

    def _on_manifest_progress(self, done: int, total: int) -> None:
        self.batch_progress_bar.setRange(0, max(1, total))
        self.batch_progress_bar.setValue(done)

    def _on_manifest_finished(self, results: list[ManifestVerificationEntry]) -> None:
        self._reset_worker_ui()
        self.batch_table.setRowCount(len(results))
        matched = 0
        failed = 0

        for row, item in enumerate(results):
            status_item = QTableWidgetItem(item.status)
            if item.status == "MATCH":
                kind = "success"
                matched += 1
            elif item.status in ("MISSING", "UNSAFE_PATH"):
                kind = "warning"
                failed += 1
            else:
                kind = "error"
                failed += 1
            status_item.setData(Qt.ItemDataRole.UserRole, kind)
            status_item.setForeground(theme_color(kind))

            self.batch_table.setItem(row, 0, status_item)

            file_item = QTableWidgetItem(item.filename)
            file_item.setFont(monospace_font(9))
            self.batch_table.setItem(row, 1, file_item)

            self.batch_table.setItem(row, 2, QTableWidgetItem(item.algorithm))

            digest_text = item.actual_digest or item.detail or item.expected_digest
            if item.status == "MISMATCH" and item.actual_digest:
                digest_text = f"{item.actual_digest} (expected {item.expected_digest[:16]}...)"
            digest_item = QTableWidgetItem(digest_text)
            digest_item.setFont(monospace_font(9))
            self.batch_table.setItem(row, 3, digest_item)

        summary = f"Manifest check: {matched} MATCH, {failed} failed/missing out of {len(results)}."
        self.batch_status_label.setText(summary)
        self._set_status(summary)

    def _on_batch_cancelled(self) -> None:
        self._reset_worker_ui()
        self.batch_status_label.setText("Batch operation cancelled.")
        self._set_status("Batch operation cancelled")

    def _export_batch_manifest(self) -> None:
        if not self._batch_manifest_entries:
            QMessageBox.information(self, "Nothing to Export", "Hash a folder first to export a manifest.")
            return
        algo_tag = self._batch_algorithm.replace("-", "").upper()
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            tr("calc.batch_export_manifest"),
            str(Path(self.batch_dir_input.text().strip() or str(Path.home())) / f"{algo_tag}SUMS"),
            "Checksum Manifest (*SUMS* *.sha256 *.md5 *.txt);;All Files (*)",
        )
        if not out_path:
            return
        lines = [f"{digest}  {rel_path}" for rel_path, digest in self._batch_manifest_entries]
        Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._set_status(f"Saved manifest to {out_path}")

    def apply_theme(self) -> None:
        for row in range(self.batch_table.rowCount()):
            item = self.batch_table.item(row, 0)
            if item is not None:
                kind = item.data(Qt.ItemDataRole.UserRole) or "success"
                item.setForeground(theme_color(str(kind)))

    def stop_background_tasks(self) -> None:
        self._cancel_active_worker()
