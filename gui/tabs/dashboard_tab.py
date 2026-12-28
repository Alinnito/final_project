"""Вкладка Дашборд безопасности"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QGroupBox, QLabel, QMessageBox,
)
from gui.widgets import MetricCard
from gui.context import TabContext

class DashboardTab(QWidget):
    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        # Карточки метрик
        cards_layout = QHBoxLayout()
        self.card_total = MetricCard("Всего запросов", "0", "обработано шлюзом", "#00b4d8")
        self.card_incidents = MetricCard("Инцидентов ИБ", "0", "высокой важности", "#f4a261")
        self.card_integrity = MetricCard("Целостность логов", "✅", "HMAC-SHA256 подпись", "#2a9d8f")
        cards_layout.addWidget(self.card_total)
        cards_layout.addWidget(self.card_incidents)
        cards_layout.addWidget(self.card_integrity)
        layout.addLayout(cards_layout)

        # Статус подсистем
        gb_state = QGroupBox("Текущий статус подсистемы информационной безопасности")
        gb_layout = QVBoxLayout(gb_state)
        lbl_info = QLabel(
            "SQLi-детектор - сигнатурный + эвристический анализ запросов, оценка риска (0–100), блокировка при ≥ 70\n"
            "Маскирование ПДн (DDM) - телефон, email, паспорт, оклад/стипендия при отображении без прав\n\n"
            "Криптографическая защита - AES-128 Fernet (паспорта, оклады, стипендии), ключ в secrets.env\n"
            "Аудит транзакций - HMAC-SHA256 + цепочка хешей + checkpoint\n"
            "Разграничение доступа - RBAC (интерфейс) + GRANT/REVOKE + RLS (PostgreSQL)"
        )
        lbl_info.setStyleSheet("color: #cbd5e1; line-height: 150%; font-size: 13px;")
        gb_layout.addWidget(lbl_info)
        layout.addWidget(gb_state)

        # Быстрые действия
        act_box = QGroupBox("Быстрые операции управления безопасностью")
        act_layout = QHBoxLayout(act_box)

        btn_verify = QPushButton("🛡️ Полная проверка целостности аудита (HMAC)")
        btn_verify.clicked.connect(self._verify_audit_integrity)
        act_layout.addWidget(btn_verify)

        btn_checkpoint = QPushButton("📌 Экспортировать checkpoint")
        btn_checkpoint.clicked.connect(self._export_checkpoint)
        act_layout.addWidget(btn_checkpoint)

        layout.addWidget(act_box)
        layout.addStretch()

        self.refresh_metrics()

    def refresh_metrics(self):
        if not self.context.audit:
            return
        total = len(self.context.audit.records)
        incidents = len(self.context.audit.get_incidents())
        self.card_total.update_value(str(total))
        self.card_incidents.update_value(str(incidents))

    def _verify_audit_integrity(self):
        self.context.audit.reload()
        corrupted = self.context.audit.verify_all_records()
        if not corrupted:
            self.card_integrity.update_value("✅")
            QMessageBox.information(
                self, "Проверка целостности",
                "УСПЕШНО!\nЦепочка хешей, HMAC и checkpoint проверены."
            )
        else:
            self.card_integrity.update_value("❌")
            QMessageBox.critical(
                self, "НАРУШЕНИЕ ЦЕЛОСТНОСТИ!",
                f"Повреждённые ID: {corrupted}"
            )

    def _export_checkpoint(self):
        if not self.context.audit.records:
            QMessageBox.warning(self, "Нет записей", "Журнал аудита пуст.")
            return
        self.context.audit.reload()
        corrupted = self.context.audit.verify_all_records()
        if corrupted:
            QMessageBox.critical(
                self, "Нарушение целостности",
                f"Checkpoint НЕ экспортирован — повреждения: {corrupted}"
            )
            return
        path = self.context.audit.export_checkpoint()
        QMessageBox.information(self, "Checkpoint сохранён", f"Файл: {path}")