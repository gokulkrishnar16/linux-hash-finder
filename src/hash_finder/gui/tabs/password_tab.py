"""Offline Password / Passphrase Generator & Entropy Strength Analyzer tab."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ...core.i18n import tr
from ...core.passwords import analyze_password, generate_passphrase, generate_password
from ..theme import monospace_font, set_widget_state


class PasswordTab(QWidget):
    """Generate offline CSPRNG passwords/passphrases and analyze password entropy."""

    send_to_hash_requested = Signal(str)

    def __init__(self, status_callback=None) -> None:
        super().__init__()
        self._status_callback = status_callback
        self._build_ui()
        self.retranslate_ui()
        self._generate_now(copy_to_analyzer=True)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        root.addWidget(self.title_label)

        # 1. Offline Generator Card
        self.gen_group = QGroupBox()
        gen_layout = QVBoxLayout(self.gen_group)
        gen_layout.setSpacing(10)

        mode_row = QHBoxLayout()
        self.mode_label = QLabel()
        mode_row.addWidget(self.mode_label)
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("", "password")
        self.mode_combo.addItem("", "passphrase")
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        mode_row.addWidget(self.mode_combo)
        mode_row.addStretch()
        gen_layout.addLayout(mode_row)

        self.opts_stack = QStackedWidget()

        # Stack 0: Random Password controls
        pw_opts = QWidget()
        pw_row = QHBoxLayout(pw_opts)
        pw_row.setContentsMargins(0, 0, 0, 0)
        pw_row.setSpacing(10)

        self.length_label = QLabel()
        pw_row.addWidget(self.length_label)
        self.length_spin = QSpinBox()
        self.length_spin.setRange(8, 128)
        self.length_spin.setValue(20)
        pw_row.addWidget(self.length_spin)

        self.upper_cb = QCheckBox("A-Z")
        self.upper_cb.setChecked(True)
        pw_row.addWidget(self.upper_cb)

        self.lower_cb = QCheckBox("a-z")
        self.lower_cb.setChecked(True)
        pw_row.addWidget(self.lower_cb)

        self.digits_cb = QCheckBox("0-9")
        self.digits_cb.setChecked(True)
        pw_row.addWidget(self.digits_cb)

        self.symbols_cb = QCheckBox()
        self.symbols_cb.setChecked(True)
        pw_row.addWidget(self.symbols_cb)

        self.ambiguous_cb = QCheckBox()
        self.ambiguous_cb.setChecked(True)
        pw_row.addWidget(self.ambiguous_cb)
        pw_row.addStretch()
        self.opts_stack.addWidget(pw_opts)

        # Stack 1: Passphrase controls
        phrase_opts = QWidget()
        phrase_row = QHBoxLayout(phrase_opts)
        phrase_row.setContentsMargins(0, 0, 0, 0)
        phrase_row.setSpacing(10)

        self.words_label = QLabel()
        phrase_row.addWidget(self.words_label)
        self.words_spin = QSpinBox()
        self.words_spin.setRange(3, 12)
        self.words_spin.setValue(5)
        phrase_row.addWidget(self.words_spin)

        self.sep_label = QLabel()
        phrase_row.addWidget(self.sep_label)
        self.sep_combo = QComboBox()
        self.sep_combo.addItem("-", "-")
        self.sep_combo.addItem("_", "_")
        self.sep_combo.addItem(".", ".")
        self.sep_combo.addItem("Space", " ")
        phrase_row.addWidget(self.sep_combo)

        self.cap_cb = QCheckBox()
        self.cap_cb.setChecked(True)
        phrase_row.addWidget(self.cap_cb)

        self.num_cb = QCheckBox()
        self.num_cb.setChecked(True)
        phrase_row.addWidget(self.num_cb)
        phrase_row.addStretch()
        self.opts_stack.addWidget(phrase_opts)

        gen_layout.addWidget(self.opts_stack)

        out_row = QHBoxLayout()
        self.generated_edit = QLineEdit()
        self.generated_edit.setFont(monospace_font(11))
        self.generated_edit.setReadOnly(True)
        out_row.addWidget(self.generated_edit, 1)

        self.generate_btn = QPushButton()
        self.generate_btn.setObjectName("PrimaryButton")
        self.generate_btn.clicked.connect(lambda: self._generate_now(copy_to_analyzer=True))
        out_row.addWidget(self.generate_btn)

        self.copy_btn = QPushButton()
        self.copy_btn.clicked.connect(self._copy_generated)
        out_row.addWidget(self.copy_btn)

        self.send_hash_btn = QPushButton()
        self.send_hash_btn.clicked.connect(self._send_to_hash)
        out_row.addWidget(self.send_hash_btn)
        gen_layout.addLayout(out_row)

        root.addWidget(self.gen_group)

        # 2. Offline Strength & Entropy Analyzer Card
        self.check_group = QGroupBox()
        chk_layout = QVBoxLayout(self.check_group)
        chk_layout.setSpacing(10)

        in_row = QHBoxLayout()
        self.test_input = QLineEdit()
        self.test_input.setFont(monospace_font(11))
        self.test_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.test_input.textChanged.connect(self._analyze_live)
        in_row.addWidget(self.test_input, 1)

        self.show_pw_cb = QCheckBox()
        self.show_pw_cb.toggled.connect(self._on_show_toggled)
        in_row.addWidget(self.show_pw_cb)

        self.clear_btn = QPushButton()
        self.clear_btn.clicked.connect(self.test_input.clear)
        in_row.addWidget(self.clear_btn)
        chk_layout.addLayout(in_row)

        meter_row = QHBoxLayout()
        self.strength_bar = QProgressBar()
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setTextVisible(False)
        meter_row.addWidget(self.strength_bar, 1)

        self.rating_badge = QLabel()
        self.rating_badge.setObjectName("VerifyBadge")
        self.rating_badge.setMinimumWidth(160)
        self.rating_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        meter_row.addWidget(self.rating_badge)
        chk_layout.addLayout(meter_row)

        self.metrics_label = QLabel()
        self.metrics_label.setObjectName("FieldHeader")
        chk_layout.addWidget(self.metrics_label)

        self.guidance_label = QLabel()
        self.guidance_label.setObjectName("MutedLabel")
        self.guidance_label.setWordWrap(True)
        chk_layout.addWidget(self.guidance_label)

        root.addWidget(self.check_group)
        root.addStretch()

    def retranslate_ui(self) -> None:
        self.title_label.setText(tr("pw.title"))
        self.gen_group.setTitle(tr("pw.gen_group"))
        self.mode_label.setText(tr("pw.mode"))
        self.mode_combo.setItemText(0, tr("pw.mode_random"))
        self.mode_combo.setItemText(1, tr("pw.mode_passphrase"))
        self.length_label.setText(tr("pw.length"))
        self.symbols_cb.setText(tr("pw.symbols"))
        self.ambiguous_cb.setText(tr("pw.no_ambiguous"))
        self.words_label.setText(tr("pw.words"))
        self.sep_label.setText(tr("pw.separator"))
        self.cap_cb.setText(tr("pw.capitalize"))
        self.num_cb.setText(tr("pw.add_number"))
        self.generate_btn.setText(tr("pw.generate"))
        self.copy_btn.setText(tr("common.copy"))
        self.send_hash_btn.setText(tr("pw.send_hash"))
        self.check_group.setTitle(tr("pw.check_group"))
        self.test_input.setPlaceholderText(tr("pw.test_placeholder"))
        self.show_pw_cb.setText(tr("calc.hmac_show"))
        self.clear_btn.setText(tr("common.clear"))
        self._analyze_live(self.test_input.text())

    def _on_mode_changed(self, _index: int) -> None:
        is_phrase = self.mode_combo.currentData() == "passphrase"
        self.opts_stack.setCurrentIndex(1 if is_phrase else 0)
        self._generate_now(copy_to_analyzer=True)

    def _on_show_toggled(self, checked: bool) -> None:
        self.test_input.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )

    def _generate_now(self, copy_to_analyzer: bool = True) -> None:
        try:
            if self.mode_combo.currentData() == "passphrase":
                secret = generate_passphrase(
                    word_count=int(self.words_spin.value()),
                    separator=str(self.sep_combo.currentData() or "-"),
                    capitalize=self.cap_cb.isChecked(),
                    append_number=self.num_cb.isChecked(),
                )
            else:
                secret = generate_password(
                    length=int(self.length_spin.value()),
                    use_upper=self.upper_cb.isChecked(),
                    use_lower=self.lower_cb.isChecked(),
                    use_digits=self.digits_cb.isChecked(),
                    use_symbols=self.symbols_cb.isChecked(),
                    exclude_ambiguous=self.ambiguous_cb.isChecked(),
                )
        except ValueError as exc:
            QMessageBox.warning(self, tr("app.title"), str(exc))
            return

        self.generated_edit.setText(secret)
        if copy_to_analyzer:
            self.test_input.setText(secret)
        if self._status_callback:
            self._status_callback(tr("pw.generated_status"))

    def _copy_generated(self) -> None:
        text = self.generated_edit.text()
        if not text:
            return
        QApplication.clipboard().setText(text)
        if self._status_callback:
            self._status_callback(tr("pw.copied"))

    def _send_to_hash(self) -> None:
        text = self.generated_edit.text() or self.test_input.text()
        if text:
            self.send_to_hash_requested.emit(text)

    def _analyze_live(self, text: str) -> None:
        analysis = analyze_password(text)
        self.strength_bar.setValue(analysis.score)

        if not text:
            self.rating_badge.setText(tr("common.waiting_input"))
            set_widget_state(self.rating_badge, "badgeState", "idle")
            self.metrics_label.setText(tr("pw.metrics_empty"))
            self.guidance_label.setText(" ".join(analysis.suggestions))
            return

        self.rating_badge.setText(f"{analysis.rating} ({analysis.entropy_bits:.1f} bits)")
        if analysis.entropy_bits >= 75:
            set_widget_state(self.rating_badge, "badgeState", "match")
        elif analysis.entropy_bits >= 45:
            set_widget_state(self.rating_badge, "badgeState", "idle")
        else:
            set_widget_state(self.rating_badge, "badgeState", "mismatch")

        self.metrics_label.setText(
            f"Length: {analysis.length}  |  Charset Pool: {analysis.pool_size}  |  "
            f"Estimated Crack Time (10B/s): {analysis.crack_time_estimate}"
        )
        notes = list(analysis.warnings) + list(analysis.suggestions)
        self.guidance_label.setText(" ".join(notes) if notes else tr("pw.strong_ok"))
