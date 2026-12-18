"""Encoder, Decoder & Data Format Inspector tab (Base64, Hex, URL, JWT, Epoch & more)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ...core.codec import (
    SUPPORTED_CODECS,
    detect_likely_encodings,
    encode_bytes,
    get_codec_spec,
    transform_text,
)
from ...core.hasher import format_size
from ...core.i18n import tr
from ..theme import monospace_font

_MAX_FILE_ENCODE_BYTES = 10 * 1024 * 1024

_CODEC_SAMPLES: tuple[tuple[str, str, str, str], ...] = (
    ("Base64", "base64", "decode", "TGludXggSGFzaCBGaW5kZXI="),
    ("Hex", "hex", "decode", "6c696e75782d686173682d66696e646572"),
    (
        "JWT",
        "jwt_inspect",
        "decode",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkxpbnV4IEFkbWluIiwiaWF0IjoxNzY2MDAwMDAwfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ),
    ("URL", "url", "decode", "https%3A%2F%2Fgithub.com%2Fgokulkrishnar16%2Flinux-hash-finder"),
    ("Morse", "morse", "decode", ".-.. .. -. ..- -..-"),
    ("Epoch", "epoch", "decode", "1766037000"),
)


class CodecTab(QWidget):
    """Live Base64 / Hex / URL / Binary / JWT / Epoch encoder and decoder."""

    send_to_hash_requested = Signal(str)

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._last_raw_bytes: bytes = b""
        self._detected_buttons: list[QPushButton] = []
        self._build_ui()
        self.retranslate_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        # Header + toolbar controls
        header = QHBoxLayout()
        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        header.addWidget(self.title_label)
        header.addStretch()

        self.format_label = QLabel()
        header.addWidget(self.format_label)
        self.codec_combo = QComboBox()
        for spec in SUPPORTED_CODECS:
            self.codec_combo.addItem(spec.label, spec.codec_id)
        self.codec_combo.currentIndexChanged.connect(self._on_codec_changed)
        header.addWidget(self.codec_combo)

        self.direction_combo = QComboBox()
        self.direction_combo.addItem("", "encode")
        self.direction_combo.addItem("", "decode")
        self.direction_combo.currentIndexChanged.connect(self._convert_live)
        header.addWidget(self.direction_combo)

        self.swap_btn = QPushButton()
        self.swap_btn.clicked.connect(self._swap_io)
        header.addWidget(self.swap_btn)

        self.load_file_btn = QPushButton()
        self.load_file_btn.clicked.connect(self._encode_file)
        header.addWidget(self.load_file_btn)

        self.clear_btn = QPushButton()
        self.clear_btn.clicked.connect(self._clear_all)
        header.addWidget(self.clear_btn)
        root.addLayout(header)

        # Quick samples + live auto-detect strip
        samples_row = QHBoxLayout()
        self.samples_label = QLabel()
        self.samples_label.setObjectName("MutedLabel")
        samples_row.addWidget(self.samples_label)
        for label, codec_id, direction, sample in _CODEC_SAMPLES:
            btn = QPushButton(label)
            btn.clicked.connect(
                lambda _c=False, cid=codec_id, d=direction, s=sample: self._load_sample(cid, d, s)
            )
            samples_row.addWidget(btn)
        samples_row.addStretch()

        self.detect_container = QWidget()
        self.detect_layout = QHBoxLayout(self.detect_container)
        self.detect_layout.setContentsMargins(0, 0, 0, 0)
        self.detect_layout.setSpacing(6)
        self.detect_prefix_label = QLabel()
        self.detect_prefix_label.setObjectName("MutedLabel")
        self.detect_layout.addWidget(self.detect_prefix_label)
        self.detect_container.setVisible(False)
        samples_row.addWidget(self.detect_container)
        root.addLayout(samples_row)

        # Input header & editor
        in_bar = QHBoxLayout()
        self.input_label = QLabel()
        self.input_label.setStyleSheet("font-weight: 600;")
        in_bar.addWidget(self.input_label)
        in_bar.addStretch()
        self.input_meta_label = QLabel()
        self.input_meta_label.setObjectName("MutedLabel")
        in_bar.addWidget(self.input_meta_label)
        root.addLayout(in_bar)

        self.input_edit = QPlainTextEdit()
        self.input_edit.setFont(monospace_font(10))
        self.input_edit.textChanged.connect(self._on_input_changed)
        root.addWidget(self.input_edit, 1)

        # Output header & editor
        out_bar = QHBoxLayout()
        self.output_label = QLabel()
        self.output_label.setStyleSheet("font-weight: 600;")
        out_bar.addWidget(self.output_label)
        out_bar.addStretch()
        self.output_meta_label = QLabel()
        self.output_meta_label.setObjectName("MutedLabel")
        out_bar.addWidget(self.output_meta_label)
        root.addLayout(out_bar)

        self.output_edit = QPlainTextEdit()
        self.output_edit.setFont(monospace_font(10))
        self.output_edit.setReadOnly(True)
        root.addWidget(self.output_edit, 1)

        # Error / status hint + output action buttons
        bottom_row = QHBoxLayout()
        self.status_badge = QLabel()
        self.status_badge.setObjectName("MutedLabel")
        self.status_badge.setWordWrap(True)
        bottom_row.addWidget(self.status_badge, 1)

        self.copy_btn = QPushButton()
        self.copy_btn.setObjectName("PrimaryButton")
        self.copy_btn.clicked.connect(self._copy_output)
        bottom_row.addWidget(self.copy_btn)

        self.save_bytes_btn = QPushButton()
        self.save_bytes_btn.setEnabled(False)
        self.save_bytes_btn.clicked.connect(self._save_output_bytes)
        bottom_row.addWidget(self.save_bytes_btn)

        self.send_hash_btn = QPushButton()
        self.send_hash_btn.setEnabled(False)
        self.send_hash_btn.clicked.connect(self._send_to_hash)
        bottom_row.addWidget(self.send_hash_btn)
        root.addLayout(bottom_row)

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("codec.title"))
        self.format_label.setText(tr("codec.format"))
        self.direction_combo.setItemText(0, tr("codec.encode"))
        self.direction_combo.setItemText(1, tr("codec.decode"))
        self.swap_btn.setText(tr("codec.swap"))
        self.load_file_btn.setText(tr("codec.load_file"))
        self.clear_btn.setText(tr("common.clear"))
        self.samples_label.setText(tr("id.samples"))
        self.detect_prefix_label.setText(tr("codec.detected"))
        self.input_label.setText(tr("codec.input"))
        self.output_label.setText(tr("codec.output"))
        self.input_edit.setPlaceholderText(tr("codec.input_placeholder"))
        self.output_edit.setPlaceholderText(tr("codec.output_placeholder"))
        self.copy_btn.setText(tr("common.copy"))
        self.save_bytes_btn.setText(tr("codec.save_bytes"))
        self.send_hash_btn.setText(tr("codec.send_hash"))
        self._update_counters()

    def _current_codec_id(self) -> str:
        return str(self.codec_combo.currentData() or "base64")

    def _current_direction(self) -> str:
        return str(self.direction_combo.currentData() or "encode")

    def _select_codec(self, codec_id: str, direction: str) -> None:
        idx = self.codec_combo.findData(codec_id)
        if idx >= 0:
            self.codec_combo.blockSignals(True)
            self.codec_combo.setCurrentIndex(idx)
            self.codec_combo.blockSignals(False)
        d_idx = self.direction_combo.findData(direction)
        if d_idx >= 0:
            self.direction_combo.blockSignals(True)
            self.direction_combo.setCurrentIndex(d_idx)
            self.direction_combo.blockSignals(False)
        self._sync_codec_capabilities()
        self._convert_live()

    def _sync_codec_capabilities(self) -> None:
        spec = get_codec_spec(self._current_codec_id())
        if not spec.supports_encode and self._current_direction() == "encode":
            d_idx = self.direction_combo.findData("decode")
            if d_idx >= 0:
                self.direction_combo.blockSignals(True)
                self.direction_combo.setCurrentIndex(d_idx)
                self.direction_combo.blockSignals(False)
        self.load_file_btn.setEnabled(spec.supports_bytes)

    def _on_codec_changed(self, _index: int) -> None:
        self._sync_codec_capabilities()
        self._convert_live()

    def _on_input_changed(self) -> None:
        self._refresh_detection_chips()
        self._convert_live()

    def _refresh_detection_chips(self) -> None:
        for btn in self._detected_buttons:
            self.detect_layout.removeWidget(btn)
            btn.deleteLater()
        self._detected_buttons.clear()

        text = self.input_edit.toPlainText()
        hints = detect_likely_encodings(text)[:3] if text.strip() else []
        if not hints:
            self.detect_container.setVisible(False)
            return

        for codec_id in hints:
            spec = get_codec_spec(codec_id)
            btn = QPushButton(spec.label.split(" (", 1)[0])
            btn.setStyleSheet("padding: 2px 8px; font-size: 11px; color: #38BDF8;")
            btn.clicked.connect(lambda _c=False, cid=codec_id: self._select_codec(cid, "decode"))
            self.detect_layout.addWidget(btn)
            self._detected_buttons.append(btn)
        self.detect_container.setVisible(True)

    def _update_counters(self) -> None:
        in_text = self.input_edit.toPlainText()
        in_bytes = len(in_text.encode("utf-8"))
        out_text = self.output_edit.toPlainText()
        self.input_meta_label.setText(f"{len(in_text)} chars ({in_bytes} B)")
        self.output_meta_label.setText(
            f"{len(out_text)} chars ({len(self._last_raw_bytes)} B)"
        )

    def _convert_live(self) -> None:
        text = self.input_edit.toPlainText()
        codec_id = self._current_codec_id()
        direction = self._current_direction()

        if not text:
            self.output_edit.clear()
            self._last_raw_bytes = b""
            self.status_badge.setStyleSheet("color: #8B949E;")
            self.status_badge.setText(tr("common.waiting_input"))
            self.save_bytes_btn.setEnabled(False)
            self.send_hash_btn.setEnabled(False)
            self._update_counters()
            return

        try:
            res = transform_text(text, codec_id, direction=direction)
        except ValueError as exc:
            self.output_edit.clear()
            self._last_raw_bytes = b""
            self.status_badge.setStyleSheet("color: #FF6B6B; font-weight: 600;")
            self.status_badge.setText(str(exc))
            self.save_bytes_btn.setEnabled(False)
            self.send_hash_btn.setEnabled(False)
            self._update_counters()
            return

        self._last_raw_bytes = res.raw_bytes
        self.output_edit.setPlainText(res.output_text)
        self.save_bytes_btn.setEnabled(bool(res.raw_bytes))
        self.send_hash_btn.setEnabled(bool(res.output_text) and not res.is_binary)
        self.status_badge.setStyleSheet("color: #00FF9D; font-weight: 600;")
        spec = get_codec_spec(codec_id)
        self.status_badge.setText(f"{spec.label} ({direction}) - {len(res.raw_bytes)} B")
        self._update_counters()

    def _swap_io(self) -> None:
        out_text = self.output_edit.toPlainText()
        if not out_text:
            return
        spec = get_codec_spec(self._current_codec_id())
        next_dir = "decode" if self._current_direction() == "encode" else "encode"
        if next_dir == "encode" and not spec.supports_encode:
            return
        d_idx = self.direction_combo.findData(next_dir)
        if d_idx >= 0:
            self.direction_combo.blockSignals(True)
            self.direction_combo.setCurrentIndex(d_idx)
            self.direction_combo.blockSignals(False)
        self.input_edit.setPlainText(out_text)

    def _encode_file(self) -> None:
        codec_id = self._current_codec_id()
        spec = get_codec_spec(codec_id)
        if not spec.supports_bytes:
            QMessageBox.information(
                self,
                tr("app.title"),
                f"{spec.label} operates on text. Select Base64, Base32, Base85, Hex, or Binary to encode files.",
            )
            return
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("codec.load_file"),
            str(Path.home()),
        )
        if not path_str:
            return
        file_path = Path(path_str)
        try:
            size = file_path.stat().st_size
            if size > _MAX_FILE_ENCODE_BYTES:
                QMessageBox.warning(
                    self,
                    tr("app.title"),
                    f"File is {format_size(size)}. Maximum size for text editor encoding is 10 MiB.",
                )
                return
            data = file_path.read_bytes()
            encoded = encode_bytes(data, codec_id)
        except OSError as exc:
            QMessageBox.warning(self, tr("app.title"), str(exc))
            return

        self.input_edit.blockSignals(True)
        self.input_edit.clear()
        self.input_edit.blockSignals(False)
        self._last_raw_bytes = data
        self.output_edit.setPlainText(encoded)
        self.save_bytes_btn.setEnabled(bool(data))
        self.send_hash_btn.setEnabled(bool(encoded))
        self.status_badge.setStyleSheet("color: #00FF9D; font-weight: 600;")
        self.status_badge.setText(f"{file_path.name} ({format_size(len(data))}) -> {spec.label}")
        self._update_counters()
        if self._status_callback:
            self._status_callback(f"Encoded {file_path.name} as {spec.label}.")

    def _save_output_bytes(self) -> None:
        if not self._last_raw_bytes:
            return
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("codec.save_bytes"),
            str(Path.home() / "decoded_output.bin"),
        )
        if not path_str:
            return
        try:
            out_path = Path(path_str)
            out_path.write_bytes(self._last_raw_bytes)
        except OSError as exc:
            QMessageBox.warning(self, tr("app.title"), str(exc))
            return
        if self._status_callback:
            self._status_callback(f"Saved {len(self._last_raw_bytes)} bytes to {out_path.name}")

    def _copy_output(self) -> None:
        text = self.output_edit.toPlainText()
        if not text:
            return
        QApplication.clipboard().setText(text)
        if self._status_callback:
            self._status_callback(tr("codec.copied"))

    def _send_to_hash(self) -> None:
        text = self.output_edit.toPlainText()
        if text:
            self.send_to_hash_requested.emit(text)

    def _load_sample(self, codec_id: str, direction: str, sample: str) -> None:
        self._select_codec(codec_id, direction)
        self.input_edit.setPlainText(sample)

    def _clear_all(self) -> None:
        self.input_edit.clear()
        self.output_edit.clear()
        self._last_raw_bytes = b""
        self.save_bytes_btn.setEnabled(False)
        self.send_hash_btn.setEnabled(False)
        self.status_badge.setStyleSheet("color: #8B949E;")
        self.status_badge.setText(tr("common.waiting_input"))
        self._update_counters()
