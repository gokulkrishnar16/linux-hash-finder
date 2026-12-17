"""3-Stage Duplicate File Finder tab."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.hasher import format_size
from ...core.i18n import tr
from ...core.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    DuplicateGroup,
    DuplicateScanResult,
    ScanOptions,
    SearchProgress,
    parse_exclude_dirs,
    parse_extensions,
)
from ...core.trash import move_to_trash
from ..theme import monospace_font
from ..workers import DuplicateWorker, start_worker
from .search_tab import open_containing_folder


class DuplicatesTab(QWidget):
    """Find and safely clean up duplicate files using size -> partial -> full hash."""

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._thread = None
        self._worker = None
        self._groups: list[DuplicateGroup] = []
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

        self.verify_with_label = QLabel()
        dir_row.addWidget(self.verify_with_label)
        self.algo_combo = QComboBox()
        self.algo_combo.addItems(["BLAKE2b", "SHA-256", "SHA-512", "MD5", "SHA-1"])
        dir_row.addWidget(self.algo_combo)
        root.addLayout(dir_row)

        # Options row
        opts_row = QHBoxLayout()
        self.recursive_cb = QCheckBox()
        self.recursive_cb.setChecked(True)
        self.hidden_cb = QCheckBox()
        self.empty_cb = QCheckBox()

        opts_row.addWidget(self.recursive_cb)
        opts_row.addWidget(self.hidden_cb)
        opts_row.addWidget(self.empty_cb)
        opts_row.addSpacing(12)

        self.ext_label = QLabel()
        opts_row.addWidget(self.ext_label)
        self.ext_input = QLineEdit()
        self.ext_input.setMaximumWidth(220)
        opts_row.addWidget(self.ext_input)

        opts_row.addStretch()

        self.scan_btn = QPushButton()
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.clicked.connect(self._start_scan)
        opts_row.addWidget(self.scan_btn)

        self.cancel_btn = QPushButton()
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_scan)
        opts_row.addWidget(self.cancel_btn)
        root.addLayout(opts_row)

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

        # Progress
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        root.addWidget(self.progress_bar)

        self.summary_label = QLabel()
        self.summary_label.setObjectName("MutedLabel")
        root.addWidget(self.summary_label)

        # Grouped tree
        self.tree = QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setAlternatingRowColors(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tree.itemDoubleClicked.connect(self._on_item_double_clicked)
        root.addWidget(self.tree, 1)

        # Selection & Trash toolbar
        actions = QHBoxLayout()
        self.select_extras_btn = QPushButton()
        self.select_extras_btn.clicked.connect(lambda: self._auto_select_duplicates("oldest"))

        self.select_shortest_btn = QPushButton()
        self.select_shortest_btn.clicked.connect(lambda: self._auto_select_duplicates("shortest"))

        self.clear_sel_btn = QPushButton()
        self.clear_sel_btn.clicked.connect(self._clear_checks)

        self.open_btn = QPushButton()
        self.open_btn.clicked.connect(self._open_current_folder)

        self.trash_btn = QPushButton()
        self.trash_btn.setObjectName("DangerButton")
        self.trash_btn.clicked.connect(self._trash_checked)

        actions.addWidget(self.select_extras_btn)
        actions.addWidget(self.select_shortest_btn)
        actions.addWidget(self.clear_sel_btn)
        actions.addStretch()
        actions.addWidget(self.open_btn)
        actions.addWidget(self.trash_btn)
        root.addLayout(actions)

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("dup.title"))
        self.dir_label.setText(tr("common.directory"))
        self.browse_btn.setText(tr("common.browse"))
        self.verify_with_label.setText(tr("dup.verify_with"))
        self.recursive_cb.setText(tr("common.recursive"))
        self.hidden_cb.setText(tr("common.include_hidden"))
        self.empty_cb.setText(tr("dup.include_empty"))
        self.ext_label.setText(tr("common.extensions"))
        self.ext_input.setPlaceholderText(tr("dup.ext_placeholder"))
        self.skip_dev_cb.setText(tr("common.skip_dev_dirs"))
        self.exclude_label.setText(tr("common.exclude_dirs"))
        self.exclude_input.setPlaceholderText(tr("common.exclude_placeholder"))
        self.scan_btn.setText(tr("dup.start"))
        self.cancel_btn.setText(tr("common.cancel"))
        if not self._groups and self._worker is None:
            self.summary_label.setText(tr("dup.ready"))
        self.tree.setHeaderLabels([
            tr("dup.col_path"),
            tr("dup.col_size"),
            tr("dup.col_modified"),
            tr("dup.col_digest"),
        ])
        self.select_extras_btn.setText(tr("dup.keep_oldest"))
        self.select_shortest_btn.setText(tr("dup.keep_shortest"))
        self.clear_sel_btn.setText(tr("dup.clear_checks"))
        self.open_btn.setText(tr("common.open_folder"))
        self.trash_btn.setText(tr("dup.move_trash"))

    def set_directory(self, directory: Path) -> None:
        if directory.is_dir():
            self.dir_input.setText(str(directory))

    def _set_status(self, msg: str) -> None:
        if self._status_callback is not None:
            self._status_callback(msg)

    def _browse_dir(self) -> None:
        selected = QFileDialog.getExistingDirectory(self, "Select Directory", self.dir_input.text())
        if selected:
            self.dir_input.setText(selected)

    def _start_scan(self) -> None:
        root_dir = Path(self.dir_input.text().strip())
        if not root_dir.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Please select a valid directory to scan.")
            return

        options = ScanOptions(
            recursive=self.recursive_cb.isChecked(),
            include_hidden=self.hidden_cb.isChecked(),
            extensions=parse_extensions(self.ext_input.text()),
            exclude_dirs=parse_exclude_dirs(self.exclude_input.text()) if self.skip_dev_cb.isChecked() else (),
            min_size=0 if self.empty_cb.isChecked() else 1,
        )

        self._groups.clear()
        self.tree.clear()
        self.scan_btn.setEnabled(False)
        self.cancel_btn.setVisible(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)
        self.summary_label.setText("Starting 3-stage duplicate scan...")
        self._set_status(f"Scanning duplicates in {root_dir}...")

        worker = DuplicateWorker(
            root=root_dir,
            algorithm=self.algo_combo.currentText(),
            include_empty=self.empty_cb.isChecked(),
            options=options,
        )
        worker.progress.connect(self._on_progress)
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
            self.summary_label.setText(
                f"{snap.stage} ({snap.files_scanned}/{snap.total_files}) — {snap.current_path}"
            )
        else:
            self.progress_bar.setRange(0, 0)
            self.summary_label.setText(f"{snap.stage} ({snap.files_scanned} files)")

    def _on_finished(self, result: DuplicateScanResult) -> None:
        self._reset_ui()
        self._groups = result.groups
        self._populate_tree()

        err_note = f" ({len(result.errors)} skipped)" if result.errors else ""
        msg = (
            f"Scanned {result.files_scanned} files: found {len(result.groups)} duplicate group(s), "
            f"{format_size(result.total_wasted_bytes)} reclaimable{err_note}."
        )
        self.summary_label.setText(msg)
        self._set_status(msg)

    def _populate_tree(self) -> None:
        self.tree.clear()
        for idx, group in enumerate(self._groups, start=1):
            parent = QTreeWidgetItem(self.tree)
            parent.setText(
                0,
                f"Group {idx} ({len(group.paths)} copies • {format_size(group.wasted_bytes)} wasted)",
            )
            parent.setText(1, format_size(group.size))
            parent.setText(2, group.algorithm)
            parent.setText(3, f"{group.digest[:20]}...")
            parent.setFont(3, monospace_font(9))
            parent.setExpanded(idx <= 15)

            for path in group.paths:
                child = QTreeWidgetItem(parent)
                child.setFlags(child.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                child.setCheckState(0, Qt.CheckState.Unchecked)
                child.setText(0, str(path))
                child.setFont(0, monospace_font(9))
                child.setData(0, Qt.ItemDataRole.UserRole, str(path))
                try:
                    stat = path.stat()
                    mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
                    child.setText(1, format_size(stat.st_size))
                    child.setText(2, mtime)
                    child.setData(2, Qt.ItemDataRole.UserRole, stat.st_mtime)
                except OSError:
                    child.setText(1, "?")
                    child.setText(2, "?")
                    child.setData(2, Qt.ItemDataRole.UserRole, 0.0)
                child.setText(3, group.digest)
                child.setFont(3, monospace_font(8))

    def _auto_select_duplicates(self, strategy: str) -> None:
        for i in range(self.tree.topLevelItemCount()):
            group_item = self.tree.topLevelItem(i)
            count = group_item.childCount()
            if count < 2:
                continue

            children = [group_item.child(c) for c in range(count)]
            if strategy == "oldest":
                keeper = min(
                    children,
                    key=lambda item: (item.data(2, Qt.ItemDataRole.UserRole) or 0.0, item.text(0)),
                )
            else:
                keeper = min(children, key=lambda item: (len(item.text(0)), item.text(0)))

            for child in children:
                child.setCheckState(
                    0,
                    Qt.CheckState.Unchecked if child is keeper else Qt.CheckState.Checked,
                )

    def _clear_checks(self) -> None:
        for i in range(self.tree.topLevelItemCount()):
            group_item = self.tree.topLevelItem(i)
            for c in range(group_item.childCount()):
                group_item.child(c).setCheckState(0, Qt.CheckState.Unchecked)

    def _checked_items(self) -> list[tuple[QTreeWidgetItem, QTreeWidgetItem, Path]]:
        items: list[tuple[QTreeWidgetItem, QTreeWidgetItem, Path]] = []
        for i in range(self.tree.topLevelItemCount()):
            group_item = self.tree.topLevelItem(i)
            for c in range(group_item.childCount()):
                child = group_item.child(c)
                if child.checkState(0) == Qt.CheckState.Checked:
                    raw_path = child.data(0, Qt.ItemDataRole.UserRole)
                    if raw_path:
                        items.append((group_item, child, Path(raw_path)))
        return items

    def _trash_checked(self) -> None:
        checked = self._checked_items()
        if not checked:
            QMessageBox.information(self, "No Files Checked", "Check the duplicate files you want to move to Trash.")
            return

        # Safety check: warn if user checked ALL copies in any group
        per_group: dict[int, int] = {}
        for i in range(self.tree.topLevelItemCount()):
            group_item = self.tree.topLevelItem(i)
            checked_in_group = sum(
                1
                for c in range(group_item.childCount())
                if group_item.child(c).checkState(0) == Qt.CheckState.Checked
            )
            if checked_in_group == group_item.childCount():
                per_group[i] = checked_in_group

        warning_extra = ""
        if per_group:
            warning_extra = (
                f"\n\nWARNING: In {len(per_group)} group(s), ALL copies are checked! "
                "You may want to keep at least one copy."
            )

        reply = QMessageBox.question(
            self,
            "Move Checked Files to Trash",
            f"Move {len(checked)} checked file(s) to Trash?{warning_extra}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        moved = 0
        failed: list[str] = []
        for group_item, child, path in checked:
            try:
                move_to_trash(path)
                group_item.removeChild(child)
                moved += 1
            except Exception as exc:
                failed.append(f"{path}: {exc}")

        # Remove groups that now have <= 1 copy remaining
        for i in range(self.tree.topLevelItemCount() - 1, -1, -1):
            group_item = self.tree.topLevelItem(i)
            if group_item.childCount() <= 1:
                self.tree.takeTopLevelItem(i)

        self._set_status(f"Moved {moved} duplicate file(s) to Trash")
        if failed:
            QMessageBox.warning(self, "Some Files Failed", "\n".join(failed[:10]))

    def _on_item_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        raw_path = item.data(0, Qt.ItemDataRole.UserRole)
        if raw_path:
            open_containing_folder(Path(raw_path))

    def _open_current_folder(self) -> None:
        item = self.tree.currentItem()
        if item is not None:
            raw_path = item.data(0, Qt.ItemDataRole.UserRole)
            if raw_path:
                open_containing_folder(Path(raw_path))

    def _on_error(self, message: str) -> None:
        self._reset_ui()
        self.summary_label.setText(f"Error: {message}")
        QMessageBox.critical(self, "Duplicate Scan Error", message)

    def _on_cancelled(self) -> None:
        self._reset_ui()
        self.summary_label.setText("Duplicate scan cancelled.")
        self._set_status("Duplicate scan cancelled")

    def _cancel_scan(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _reset_ui(self) -> None:
        self.scan_btn.setEnabled(True)
        self.cancel_btn.setVisible(False)
        self.progress_bar.setVisible(False)
        self._worker = None
        self._thread = None

    def stop_background_tasks(self) -> None:
        self._cancel_scan()
