"""Target-Hash Directory Search tab."""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.hasher import SUPPORTED_ALGORITHMS, format_size
from ...core.i18n import tr
from ...core.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    FileHashHit,
    ScanOptions,
    SearchProgress,
    SearchResult,
    parse_exclude_dirs,
    parse_extensions,
)
from ..theme import monospace_font
from ..workers import HashSearchWorker, start_worker


def _safe_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection characters in CSV cells."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


def open_containing_folder(file_path: Path) -> None:
    """Open the parent folder in the desktop file manager."""
    folder = file_path.parent if file_path.is_file() else file_path
    if os.name == "posix":
        xdg_open = shutil.which("xdg-open")
        if xdg_open:
            subprocess.Popen([xdg_open, str(folder)])
            return
    elif os.name == "nt" and file_path.is_file():
        explorer = shutil.which("explorer")
        if explorer:
            subprocess.Popen([explorer, "/select,", str(file_path)])
            return
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))


class SearchTab(QWidget):
    """Find files inside a Linux directory tree matching one or more target hashes."""

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._thread = None
        self._worker = None
        self._hits: list[FileHashHit] = []
        self._build_ui()
        self.retranslate_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        root.addWidget(self.title_label)

        # Directory + Algorithm row
        dir_row = QHBoxLayout()
        self.dir_label = QLabel()
        dir_row.addWidget(self.dir_label)
        self.dir_input = QLineEdit(str(Path.home()))
        self.dir_input.setFont(monospace_font(10))
        dir_row.addWidget(self.dir_input, 1)

        self.browse_btn = QPushButton()
        self.browse_btn.clicked.connect(self._browse_dir)
        dir_row.addWidget(self.browse_btn)

        self.algo_label = QLabel()
        dir_row.addWidget(self.algo_label)
        self.algo_combo = QComboBox()
        self.algo_combo.addItem("", "Auto")
        for algo in SUPPORTED_ALGORITHMS:
            self.algo_combo.addItem(algo, algo)
        dir_row.addWidget(self.algo_combo)
        root.addLayout(dir_row)

        # Target hash input
        self.target_group = QGroupBox()
        target_layout = QVBoxLayout(self.target_group)
        self.targets_edit = QPlainTextEdit()
        self.targets_edit.setFont(monospace_font(10))
        self.targets_edit.setMaximumHeight(88)
        target_layout.addWidget(self.targets_edit)
        root.addWidget(self.target_group)

        # Filter options row
        filters_row = QHBoxLayout()
        self.recursive_cb = QCheckBox()
        self.recursive_cb.setChecked(True)
        self.hidden_cb = QCheckBox()
        self.symlinks_cb = QCheckBox()

        filters_row.addWidget(self.recursive_cb)
        filters_row.addWidget(self.hidden_cb)
        filters_row.addWidget(self.symlinks_cb)
        filters_row.addSpacing(12)

        self.ext_label = QLabel()
        filters_row.addWidget(self.ext_label)
        self.ext_input = QLineEdit()
        self.ext_input.setMaximumWidth(200)
        filters_row.addWidget(self.ext_input)

        self.min_kb_label = QLabel()
        filters_row.addWidget(self.min_kb_label)
        self.min_kb_spin = QSpinBox()
        self.min_kb_spin.setRange(0, 10_000_000)
        self.min_kb_spin.setValue(0)
        filters_row.addWidget(self.min_kb_spin)

        filters_row.addStretch()

        self.scan_btn = QPushButton()
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.clicked.connect(self._start_search)
        filters_row.addWidget(self.scan_btn)

        self.cancel_btn = QPushButton()
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_search)
        filters_row.addWidget(self.cancel_btn)

        root.addLayout(filters_row)

        # Exclusion presets row
        excl_row = QHBoxLayout()
        self.skip_dev_cb = QCheckBox()
        self.skip_dev_cb.setChecked(True)
        self.skip_dev_cb.toggled.connect(lambda on: self.exclude_input.setEnabled(on))
        excl_row.addWidget(self.skip_dev_cb)

        self.exclude_label = QLabel()
        excl_row.addWidget(self.exclude_label)
        self.exclude_input = QLineEdit(", ".join(DEFAULT_EXCLUDED_DIRS))
        self.exclude_input.setFont(monospace_font(9))
        excl_row.addWidget(self.exclude_input, 1)
        root.addLayout(excl_row)

        # Progress bar + status
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.progress_label = QLabel()
        self.progress_label.setObjectName("MutedLabel")
        root.addWidget(self.progress_label)

        # Results table
        self.table = QTableWidget(0, 5)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.table.setColumnWidth(3, 190)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.doubleClicked.connect(self._open_selected_folder)
        root.addWidget(self.table, 1)

        # Action toolbar
        actions = QHBoxLayout()
        self.open_btn = QPushButton()
        self.open_btn.clicked.connect(self._open_selected_folder)
        self.copy_path_btn = QPushButton()
        self.copy_path_btn.clicked.connect(self._copy_selected_path)
        self.export_csv_btn = QPushButton()
        self.export_csv_btn.clicked.connect(lambda: self._export_results("csv"))
        self.export_json_btn = QPushButton()
        self.export_json_btn.clicked.connect(lambda: self._export_results("json"))

        actions.addWidget(self.open_btn)
        actions.addWidget(self.copy_path_btn)
        actions.addStretch()
        actions.addWidget(self.export_csv_btn)
        actions.addWidget(self.export_json_btn)
        root.addLayout(actions)

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("search.title"))
        self.dir_label.setText(tr("common.directory"))
        self.browse_btn.setText(tr("common.browse"))
        self.algo_label.setText(tr("common.algorithm"))
        self.algo_combo.setItemText(0, tr("common.auto"))
        self.target_group.setTitle(tr("search.targets_group"))
        self.targets_edit.setPlaceholderText(tr("search.targets_placeholder"))
        self.recursive_cb.setText(tr("common.recursive"))
        self.hidden_cb.setText(tr("common.include_hidden"))
        self.symlinks_cb.setText(tr("common.follow_symlinks"))
        self.ext_label.setText(tr("common.extensions"))
        self.ext_input.setPlaceholderText(tr("search.ext_placeholder"))
        self.skip_dev_cb.setText(tr("common.skip_dev_dirs"))
        self.exclude_label.setText(tr("common.exclude_dirs"))
        self.exclude_input.setPlaceholderText(tr("common.exclude_placeholder"))
        self.min_kb_label.setText(tr("search.min_kb"))
        self.scan_btn.setText(tr("search.start"))
        self.cancel_btn.setText(tr("common.cancel"))
        if not self._hits and self._worker is None:
            self.progress_label.setText(tr("search.ready"))
        self.table.setHorizontalHeaderLabels([
            tr("search.col_name"),
            tr("search.col_algo"),
            tr("search.col_size"),
            tr("search.col_digest"),
            tr("search.col_path"),
        ])
        self.open_btn.setText(tr("common.open_folder"))
        self.copy_path_btn.setText(tr("common.copy_path"))
        self.export_csv_btn.setText(tr("search.export_csv"))
        self.export_json_btn.setText(tr("search.export_json"))

    def set_directory(self, directory: Path) -> None:
        if directory.is_dir():
            self.dir_input.setText(str(directory))

    def _set_status(self, msg: str) -> None:
        if self._status_callback is not None:
            self._status_callback(msg)

    def _browse_dir(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, "Select Directory to Search", self.dir_input.text())
        if selected:
            self.dir_input.setText(selected)

    def _start_search(self) -> None:
        root_dir = Path(self.dir_input.text().strip())
        if not root_dir.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Please select a valid directory to search.")
            return

        targets = [line.strip() for line in self.targets_edit.toPlainText().splitlines() if line.strip()]
        if not targets:
            QMessageBox.warning(self, "Missing Target Hash", "Enter at least one target hash to search for.")
            return

        options = ScanOptions(
            recursive=self.recursive_cb.isChecked(),
            include_hidden=self.hidden_cb.isChecked(),
            follow_symlinks=self.symlinks_cb.isChecked(),
            extensions=parse_extensions(self.ext_input.text()),
            exclude_dirs=parse_exclude_dirs(self.exclude_input.text()) if self.skip_dev_cb.isChecked() else (),
            min_size=self.min_kb_spin.value() * 1024,
        )

        self._hits.clear()
        self.table.setRowCount(0)
        self.scan_btn.setEnabled(False)
        self.cancel_btn.setVisible(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)
        self.progress_label.setText("Indexing directory...")
        self._set_status(f"Searching {root_dir}...")

        worker = HashSearchWorker(
            root=root_dir,
            target_hashes=targets,
            algorithm=self.algo_combo.currentData() or "Auto",
            options=options,
        )
        worker.progress.connect(self._on_progress)
        worker.hit.connect(self._on_hit)
        self._thread, self._worker = start_worker(
            self,
            worker,
            on_finished=self._on_finished,
            on_error=self._on_error,
            on_cancelled=self._on_cancelled,
        )

    def _on_progress(self, snap: SearchProgress) -> None:
        if snap.total_files > 0:
            self.progress_bar.setRange(0, snap.total_files)
            self.progress_bar.setValue(snap.files_scanned)
            self.progress_label.setText(
                f"{snap.stage} ({snap.files_scanned}/{snap.total_files}) — {snap.current_path}"
            )
        else:
            self.progress_bar.setRange(0, 0)
            self.progress_label.setText(f"{snap.stage} {snap.current_path}")

    def _on_hit(self, hit: FileHashHit) -> None:
        self._hits.append(hit)
        row = self.table.rowCount()
        self.table.insertRow(row)

        self.table.setItem(row, 0, QTableWidgetItem(hit.path.name))
        self.table.setItem(row, 1, QTableWidgetItem(hit.algorithm))
        self.table.setItem(row, 2, QTableWidgetItem(format_size(hit.size)))

        digest_item = QTableWidgetItem(hit.digest)
        digest_item.setFont(monospace_font(9))
        self.table.setItem(row, 3, digest_item)

        path_item = QTableWidgetItem(str(hit.path))
        path_item.setFont(monospace_font(9))
        self.table.setItem(row, 4, path_item)

    def _on_finished(self, result: SearchResult) -> None:
        self._reset_ui()
        err_note = f" ({len(result.errors)} skipped)" if result.errors else ""
        summary = (
            f"Found {len(result.hits)} match(es) across {result.files_scanned} files "
            f"({format_size(result.bytes_scanned)}){err_note}."
        )
        self.progress_label.setText(summary)
        self._set_status(summary)

    def _on_error(self, message: str) -> None:
        self._reset_ui()
        self.progress_label.setText(f"Error: {message}")
        QMessageBox.critical(self, "Search Error", message)

    def _on_cancelled(self) -> None:
        self._reset_ui()
        self.progress_label.setText(f"Search cancelled. {len(self._hits)} match(es) found before stop.")
        self._set_status("Hash search cancelled")

    def _cancel_search(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _reset_ui(self) -> None:
        self.scan_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self.progress_bar.setVisible(False)
        self._worker = None
        self._thread = None

    def _selected_hit(self) -> FileHashHit | None:
        row = self.table.currentRow()
        if 0 <= row < len(self._hits):
            return self._hits[row]
        return None

    def _open_selected_folder(self) -> None:
        hit = self._selected_hit()
        if hit is not None:
            open_containing_folder(hit.path)

    def _copy_selected_path(self) -> None:
        hit = self._selected_hit()
        if hit is not None:
            QApplication.clipboard().setText(str(hit.path))
            self._set_status(f"Copied path: {hit.path}")

    def _export_results(self, fmt: str) -> None:
        if not self._hits:
            QMessageBox.information(self, "No Results", "There are no matched files to export.")
            return
        ext = "csv" if fmt == "csv" else "json"
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export Matches as {ext.upper()}",
            str(Path.home() / f"hash_matches.{ext}"),
            f"{ext.upper()} Files (*.{ext});;All Files (*)",
        )
        if not out_path:
            return

        if fmt == "csv":
            with Path(out_path).open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["file_name", "algorithm", "size_bytes", "digest", "full_path"])
                for h in self._hits:
                    writer.writerow([
                        _safe_csv_cell(h.path.name),
                        h.algorithm,
                        h.size,
                        h.digest,
                        _safe_csv_cell(str(h.path)),
                    ])
        else:
            payload = [
                {
                    "file_name": h.path.name,
                    "algorithm": h.algorithm,
                    "size_bytes": h.size,
                    "digest": h.digest,
                    "full_path": str(h.path),
                }
                for h in self._hits
            ]
            Path(out_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self._set_status(f"Exported {len(self._hits)} results to {out_path}")

    def stop_background_tasks(self) -> None:
        self._cancel_search()
