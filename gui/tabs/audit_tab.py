"""Вкладка Журнал аудита и инциденты"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox,
    QFileDialog,
)
from PySide6.QtGui import QColor

from core.rbac_manager import Permission
from gui.context import TabContext

class AuditTab(QWidget):
    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        layout = QVBoxLayout(self)

        filter_bar = QHBoxLayout()
        filter_bar.addWidget(QLabel("Фильтр:"))

        self.btn_filter_all = QPushButton("Все события")
        self.btn_filter_all.clicked.connect(lambda: self.refresh(only_incidents=False))
        filter_bar.addWidget(self.btn_filter_all)

        self.btn_filter_inc = QPushButton("Только инциденты ИБ")
        self.btn_filter_inc.setObjectName("btn_danger")
        self.btn_filter_inc.clicked.connect(lambda: self.refresh(only_incidents=True))
        filter_bar.addWidget(self.btn_filter_inc)

        filter_bar.addStretch()

        btn_verify = QPushButton("Проверить целостность (HMAC)")
        btn_verify.clicked.connect(self._verify_audit_integrity)
        filter_bar.addWidget(btn_verify)

        btn_export = QPushButton("Экспорт журнала (JSON)")
        btn_export.clicked.connect(self._export_audit_json)
        filter_bar.addWidget(btn_export)

        btn_import = QPushButton("Импорт журнала (JSON)")
        btn_import.clicked.connect(self._import_audit_json)
        filter_bar.addWidget(btn_import)

        layout.addLayout(filter_bar)

        self.table_audit = QTableWidget()
        self.table_audit.setColumnCount(8)
        self.table_audit.setHorizontalHeaderLabels([
            "ID", "Время", "Пользователь", "IP-адрес", "Операция",
            "Уровень риска", "Статус", "Запрос",
        ])
        self.table_audit.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        layout.addWidget(self.table_audit)

    def refresh(self, only_incidents=False):
        self.context.audit.reload()
        records = (
            self.context.audit.get_incidents()
            if only_incidents
            else self.context.audit.records
        )
        self.table_audit.setRowCount(len(records))
        for idx, r in enumerate(reversed(records)):
            self.table_audit.setItem(idx, 0, QTableWidgetItem(str(r.record_id)))
            self.table_audit.setItem(idx, 1, QTableWidgetItem(r.timestamp))
            self.table_audit.setItem(idx, 2, QTableWidgetItem(r.username))
            self.table_audit.setItem(idx, 3, QTableWidgetItem(r.client_ip))
            self.table_audit.setItem(idx, 4, QTableWidgetItem(r.operation_type))

            item_risk = QTableWidgetItem(f"{r.risk_score}/100")
            if r.risk_score >= 70:
                item_risk.setBackground(QColor("#781c24"))
            elif r.risk_score >= 40:
                item_risk.setBackground(QColor("#664d03"))
            else:
                item_risk.setBackground(QColor("#0f5132"))
            item_risk.setForeground(QColor("#ffffff"))
            self.table_audit.setItem(idx, 5, item_risk)

            status = "ЗАБЛОКИРОВАН" if r.is_blocked else "Разрешен"
            self.table_audit.setItem(idx, 6, QTableWidgetItem(status))

            if r.query_text:
                display = r.query_text
            elif r.table_name:
                display = f"{r.operation_type} {r.table_name} (id={r.record_id_ref})"
            else:
                display = r.operation_type
            self.table_audit.setItem(idx, 7, QTableWidgetItem(display))

    def _verify_audit_integrity(self):
        self.context.audit.reload()
        corrupted = self.context.audit.verify_all_records()
        if not corrupted:
            QMessageBox.information(
                self, "Проверка целостности",
                "УСПЕШНО!\nЦепочка хешей, HMAC и checkpoint проверены."
            )
        else:
            QMessageBox.critical(
                self, "НАРУШЕНИЕ ЦЕЛОСТНОСТИ!",
                f"Повреждённые ID: {corrupted}"
            )

    def _export_audit_json(self):
        u = self.context.current_user
        if not u.has_permission(Permission.EXPORT_INCIDENTS):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на экспорт.")
            return
        try:
            self.context.audit.reload()
        except Exception:
            pass
        json_data = self.context.audit.export_json()
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить журнал", "audit_logs_backup.json", "JSON Files (*.json)"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(json_data)
            QMessageBox.information(
                self, "Экспорт завершён",
                f"Журнал сохранён:\n{path}\n\nЗаписей: {len(self.context.audit.records)}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить:\n{e}")

    def _import_audit_json(self):
        u = self.context.current_user
        if not u.has_permission(Permission.IMPORT_AUDIT_LOGS):
            QMessageBox.warning(self, "Доступ запрещён", "Импорт недоступен")
            return

        path, _ = QFileDialog.getOpenFileName(
            self, "Выберите файл для импорта", "", "JSON Files (*.json)"
        )
        if not path:
            return

        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Question)
        msg.setWindowTitle("Подтверждение импорта")
        msg.setText("Импорт ПОЛНОСТЬЮ ЗАМЕНИТ текущий журнал.\nПродолжить?")
        btn_yes = msg.addButton("Да, продолжить", QMessageBox.YesRole)
        btn_no = msg.addButton("Отмена", QMessageBox.NoRole)
        msg.setDefaultButton(btn_no)
        msg.exec()
        if msg.clickedButton() != btn_yes:
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                json_data = f.read()
            count = self.context.audit.import_from_json(json_data)
            QMessageBox.information(
                self, "Импорт завершён",
                f"Восстановлено записей: {count}"
            )
            self.refresh()
            self._verify_audit_integrity()
        except Exception as e:
            QMessageBox.critical(self, "Ошибка импорта", f"Не удалось:\n{e}")