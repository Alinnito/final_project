"""Вкладка Инспектор SQL-запросов"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTextEdit,
    QComboBox, QPushButton, QTableWidget, QTableWidgetItem,
    QSplitter, QMessageBox, QHeaderView,
)
from PySide6.QtCore import Qt
from core.rbac_manager import Permission
from gui.context import TabContext
from gui.widgets import RiskIndicator

class InspectorTab(QWidget):
    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        splitter = QSplitter(Qt.Vertical)

        # Верхняя панель
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)

        preset_layout = QHBoxLayout()
        preset_layout.addWidget(QLabel("Выбрать тестовый шаблон запроса:"))
        self.combo_presets = QComboBox()
        self.combo_presets.addItem("Пользовательский ввод", "")
        self.combo_presets.addItem(
            "Легитимный: Выборка студентов кафедры",
            "SELECT s.id, s.last_name, s.first_name, s.middle_name, g.name AS group_name "
            "FROM students s JOIN groups g ON s.group_id = g.id WHERE g.name = 'БИБ-21';",
        )
        self.combo_presets.addItem(
            "Легитимный: Запрос данных сотрудника",
            "SELECT id, last_name, first_name, middle_name, phone, email FROM teachers WHERE id = 1;",
        )
        self.combo_presets.addItem(
            "Атака SQLi 1: Логическое тождество (Tautology Bypass)",
            "SELECT * FROM users WHERE username = 'admin' OR '1'='1' -- AND pass = 'pwd';",
        )
        self.combo_presets.addItem(
            "Атака SQLi 2: Внедрение UNION SELECT для кражи данных",
            "SELECT last_name, first_name, middle_name FROM students UNION SELECT passport_encrypted FROM teachers; --",
        )
        self.combo_presets.addItem(
            "Атака SQLi 3: Составной запрос (Stacked Query / DROP)",
            "SELECT id FROM teachers; DROP TABLE students; --",
        )
        self.combo_presets.addItem(
            "Атака SQLi 4: Слепая инъекция по времени (Time-Based)",
            "SELECT * FROM teachers WHERE id = 1 AND pg_sleep(5);",
        )
        self.combo_presets.addItem(
            "Атака SQLi 5: Попытка чтения системного каталога",
            "SELECT table_name FROM information_schema.tables WHERE table_schema='public';",
        )
        self.combo_presets.currentIndexChanged.connect(self._on_preset_selected)
        preset_layout.addWidget(self.combo_presets)
        top_layout.addLayout(preset_layout)

        top_layout.addWidget(QLabel("SQL-запрос к СУБД:"))
        self.txt_query = QTextEdit()
        self.txt_query.setPlaceholderText("Введите SQL-запрос для проверки и выполнения...")
        self.txt_query.setMinimumHeight(80)
        top_layout.addWidget(self.txt_query)

        top_layout.addWidget(QLabel("Оценка угрозы безопасности:"))
        self.risk_indicator = RiskIndicator()
        top_layout.addWidget(self.risk_indicator)

        self.lbl_verdict = QLabel("Готов к проверке запроса")
        self.lbl_verdict.setStyleSheet("color: #a0aec0; font-style: italic;")
        top_layout.addWidget(self.lbl_verdict)

        btn_row = QHBoxLayout()
        self.btn_inspect = QPushButton("Анализировать угрозу")
        self.btn_inspect.clicked.connect(self._inspect_current_query)
        btn_row.addWidget(self.btn_inspect)

        self.btn_execute = QPushButton("Выполнить SQL")
        self.btn_execute.setObjectName("btn_success")
        self.btn_execute.clicked.connect(self._execute_secure_query)
        btn_row.addWidget(self.btn_execute)

        top_layout.addLayout(btn_row)
        splitter.addWidget(top_widget)

        # Нижняя панель
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.addWidget(QLabel("Результат выполнения запроса (с применением маскирования):"))
        self.table_results = QTableWidget()
        bottom_layout.addWidget(self.table_results)
        splitter.addWidget(bottom_widget)

        layout.addWidget(splitter)

    def _on_preset_selected(self, idx):
        query = self.combo_presets.currentData()
        if query:
            self.txt_query.setPlainText(query)
            self._inspect_current_query()

    def _inspect_current_query(self):
        query = self.txt_query.toPlainText().strip()
        result = self.context.sqli.inspect_query(query)
        self.risk_indicator.set_risk(result.risk_score)
        self.lbl_verdict.setText(f"Вердикт: {result.explanation}")
        return result

    def _execute_secure_query(self):
        query = self.txt_query.toPlainText().strip()
        if not query:
            QMessageBox.warning(self, "Предупреждение", "Введите текст SQL-запроса!")
            return

        result = self.context.sqli.inspect_query(query)
        self.risk_indicator.set_risk(result.risk_score)
        self.lbl_verdict.setText(f"Вердикт: {result.explanation}")

        is_blocked = (result.action == "BLOCK")
        first_word = query.strip().split()[0].upper() if query.strip() else ""
        operation = first_word if first_word in (
            "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE"
        ) else "SELECT"

        # Логирование
        if is_blocked or operation == "SELECT":
            self.context.audit.log_event(
                username=self.context.current_user.username,
                client_ip=self.context.current_user.ip_address,
                query=query,
                risk_score=result.risk_score,
                is_blocked=is_blocked,
                incident_type=", ".join(result.attack_categories) if result.attack_categories else None,
            )

        if is_blocked:
            QMessageBox.critical(
                self, "Атака заблокирована!",
                f"Запрос заблокирован!\n\n"
                f"Уровень риска: {result.risk_score}/100\n"
                f"Категория: {', '.join(result.attack_categories)}\n"
                f"Правила: {', '.join(result.matched_rules)}"
            )
            return

        # Проверка прав
        ddl_ops = {"DROP", "ALTER", "CREATE", "TRUNCATE"}
        dml_ops = {"INSERT", "UPDATE", "DELETE"}
        u = self.context.current_user
        if first_word in ddl_ops and not u.has_permission(Permission.EXECUTE_DDL):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на DDL.")
            return
        if first_word in dml_ops and not u.has_permission(Permission.WRITE_DATA):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на изменение данных.")
            return

        # Выполнение
        try:
            cols, rows = self.context.db.execute_query(
                query,
                department_id=u.department_id,
                student_id=u.student_id,
            )

            if operation in ("INSERT", "UPDATE", "DELETE"):
                self.context.audit.reload()

            # Маскирование
            can_see_raw = u.can_view_sensitive()
            self.table_results.setColumnCount(len(cols))
            self.table_results.setRowCount(len(rows))
            self.table_results.setHorizontalHeaderLabels(cols)

            for r_idx, row in enumerate(rows):
                for c_idx, val in enumerate(row):
                    col_name = cols[c_idx].lower()
                    cell_str = str(val) if val is not None else "NULL"

                    if not can_see_raw:
                        if "phone" in col_name:
                            cell_str = self.context.crypto.mask_phone(cell_str)
                        elif "email" in col_name:
                            cell_str = self.context.crypto.mask_email(cell_str)
                        elif "passport" in col_name:
                            cell_str = self.context.crypto.mask_passport(cell_str)
                        elif "salary" in col_name or "scholarship" in col_name:
                            cell_str = self.context.crypto.mask_salary(cell_str)

                    if can_see_raw and ("encrypted" in col_name):
                        decrypted = self.context.crypto.decrypt_field(cell_str)
                        cell_str = f"{decrypted} [Расшифровано]"

                    self.table_results.setItem(r_idx, c_idx, QTableWidgetItem(cell_str))

            self.table_results.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        except Exception as e:
            QMessageBox.critical(self, "Ошибка выполнения SQL", f"Ошибка СУБД: {e}")