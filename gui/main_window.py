from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
    QLabel, QPushButton, QTextEdit, QLineEdit, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox, QGroupBox, QSplitter,
    QFileDialog
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from core.crypto_engine import CryptoEngine
from core.sqli_detector import SQLiDetector
from core.audit_logger import AuditLogger
from core.rbac_manager import RBACManager, Permission
from core.db_connector import DBConnector
from gui.widgets import MetricCard, RiskIndicator

DARK_STYLE = """
QMainWindow {
    background-color: #191b1f;
}
QWidget {
    color: #e0e6ed;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 13px;
}
QTabWidget::pane {
    border: 1px solid #333942;
    background-color: #1f232a;
    border-radius: 4px;
}
QTabBar::tab {
    background-color: #252a33;
    color: #a0aec0;
    padding: 8px 16px;
    margin-right: 2px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}
QTabBar::tab:selected {
    background-color: #1f232a;
    color: #00b4d8;
    font-weight: bold;
    border-bottom: 2px solid #00b4d8;
}
QPushButton {
    background-color: #007acc;
    color: white;
    border: none;
    border-radius: 4px;
    padding: 7px 15px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #0098ff;
}
QPushButton:pressed {
    background-color: #005999;
}
QPushButton#btn_danger {
    background-color: #e63946;
}
QPushButton#btn_danger:hover {
    background-color: #ff4d5e;
}
QPushButton#btn_success {
    background-color: #2a9d8f;
}
QPushButton#btn_success:hover {
    background-color: #38b2a3;
}
QLineEdit, QTextEdit, QComboBox {
    background-color: #14171c;
    border: 1px solid #333942;
    border-radius: 4px;
    color: #ffffff;
    padding: 6px;
}
QLineEdit:focus, QTextEdit:focus, QComboBox:focus {
    border: 1px solid #00b4d8;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    color: #000000;
    selection-background-color: #007acc;
    selection-color: #ffffff;
}
QMessageBox QLabel {
    color: #000000
}
QTableWidget {
    background-color: #191b1f;
    border: 1px solid #333942;
    gridline-color: #2d333b;
    border-radius: 4px;
}
QHeaderView::section {
    background-color: #252a33;
    color: #e0e6ed;
    padding: 6px;
    border: 1px solid #333942;
    font-weight: bold;
}
QGroupBox {
    border: 1px solid #333942;
    border-radius: 6px;
    margin-top: 10px;
    font-weight: bold;
    color: #00b4d8;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px;
}
"""
class MainWindow(QMainWindow):
    def __init__(self, rbac=None, current_user=None, db_connector=None):
        super().__init__()
        self.setWindowTitle("DBSecGuard — Комплексная система защиты баз данных PostgreSQL")
        self.resize(1150, 750)
        self.setStyleSheet(DARK_STYLE)

        self.crypto = CryptoEngine()
        self.db = db_connector or DBConnector()
        self.sqli = SQLiDetector()
        self.rbac = rbac or RBACManager()

        if current_user is None:
            raise ValueError("Пользователь не найден")
        self.current_user = current_user

        can_view_audit = self.current_user.has_permission(Permission.VIEW_AUDIT_LOGS)
        self.audit = AuditLogger(
            self.crypto,
            db_connector=self.db,
            load_history=can_view_audit
        )

        self.init_ui()

        # Проверка целостности и Checkpoint при запуске
        if can_view_audit and self.audit.records:
            corrupted = self.audit.verify_all_records()
            if corrupted:
                self.card_integrity.update_value("❌")
                QMessageBox.warning(
                    self, "Нарушение целостности аудита",
                    f"При запуске обнаружены повреждённые записи: {corrupted}\n\n"
                    f"Проверьте журнал аудита. Checkpoint не обновлён."
                )
            else:
                self.audit.export_checkpoint()

        self.update_dashboard_metrics()
        self.load_audit_table()

    def init_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(12, 12, 12, 12)
        main_layout.setSpacing(10)

        # Верхняя панель статуса
        top_bar = QHBoxLayout()
        lbl_brand = QLabel("🛡️ DBSecGuard")
        lbl_brand.setStyleSheet("font-size: 16px; font-weight: bold; color: #00b4d8;")
        top_bar.addWidget(lbl_brand)

        top_bar.addStretch()

        self.lbl_status = QLabel(f"СУБД: {self.db.mode}")
        self.lbl_status.setStyleSheet("color: #a0aec0; font-size: 12px; background: #252a33;"
                                      " padding: 4px 10px; border-radius: 4px;")
        top_bar.addWidget(self.lbl_status)

        lbl_user = QLabel("Пользователь:")
        top_bar.addWidget(lbl_user)

        self.lbl_current_role = QLabel(
            f"{self.current_user.username} ({self.current_user.role.value})"
        )
        self.lbl_current_role.setStyleSheet(
            "color: #00b4d8; font-size: 12px; font-weight: bold; "
            "background: #252a33; padding: 4px 10px; border-radius: 4px;"
        )
        top_bar.addWidget(self.lbl_current_role)

        main_layout.addLayout(top_bar)

        # Вкладки: создать только разрешенные
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)
        u = self.current_user

        if u.has_permission(Permission.VIEW_DASHBOARD):
            self.tab_dash = QWidget()
            self.tabs.addTab(self.tab_dash, "📊 Дашборд безопасности")
            self.setup_dash_tab()

        if u.has_permission(Permission.VIEW_INSPECTOR):
            self.tab_inspector = QWidget()
            self.tabs.addTab(self.tab_inspector, "🔍 Инспектор запросов и WAF")
            self.setup_inspector_tab()

        if u.has_permission(Permission.VIEW_AUDIT_LOGS):
            self.tab_audit = QWidget()
            self.tabs.addTab(self.tab_audit, "📋 Журнал аудита и инциденты")
            self.setup_audit_tab()

        if u.has_permission(Permission.VIEW_MASKING):
            self.tab_masking = QWidget()
            self.tabs.addTab(self.tab_masking, "🔒 Маскирование и шифрование")
            self.setup_masking_tab()

        if u.has_permission(Permission.MANAGE_USERS):
            self.tab_users = QWidget()
            self.tabs.addTab(self.tab_users, "👥 Пользователи")
            # self.setup_users_tab()

        if u.has_permission(Permission.VIEW_STUDENTS):
            self.tab_students = QWidget()
            self.tabs.addTab(self.tab_students, "🎓 Мои студенты")
            # self.setup_students_tab()

        if u.has_permission(Permission.VIEW_GRADES):
            self.tab_grades = QWidget()
            self.tabs.addTab(self.tab_grades, "📝 Оценки и посещаемость")
            # self.setup_grades_tab()

        if u.has_permission(Permission.VIEW_LESSONS):
            self.tab_lessons = QWidget()
            self.tabs.addTab(self.tab_lessons, "📅 Моё расписание")
            # self.setup_lessons_tab()

        if u.has_permission(Permission.VIEW_SETTINGS):
            self.tab_settings = QWidget()
            self.tabs.addTab(self.tab_settings, "⚙️ Настройки")
            # self.setup_settings_tab()

        if u.has_permission(Permission.VIEW_HELP):
            self.tab_help = QWidget()
            self.tabs.addTab(self.tab_help, "❓ Справка по системе")
            # self.setup_help_tab()

    def setup_dash_tab(self):
        layout = QVBoxLayout(self.tab_dash)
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

        # Блок описания состояния безопасности
        gb_state = QGroupBox("Текущий статус подсистемы информационной безопасности")
        gb_layout = QVBoxLayout(gb_state)
        lbl_info = QLabel(
            "• Механизм фильтрации запросов (WAF на уровне приложения): АКТИВЕН (сигнатурный и эвристический анализ)\n"
            "• Динамическое маскирование персональных данных (DDM): ВКЛЮЧЕНО для номеров телефонов, email, паспортов\n"
            "• Криптографическая защита конфиденциальных полей: AES-128 Fernet; ключ задаётся в конфигурации приложения\n"
            "• Аудит транзакций: АКТИВЕН с расчетом цифровой контрольной суммы HMAC для каждой записи\n"
            "• Политики разграничения доступа: Ролевая модель RBAC с контролем доступа к атрибутам через маскирование"
        )
        lbl_info.setStyleSheet("color: #cbd5e1; line-height: 150%; font-size: 13px;")
        gb_layout.addWidget(lbl_info)
        layout.addWidget(gb_state)

        # Быстрые действия
        act_box = QGroupBox("Быстрые операции управления безопасностью")
        act_layout = QHBoxLayout(act_box)
        btn_verify = QPushButton("🛡️ Полная проверка целостности аудита (HMAC)")
        btn_verify.clicked.connect(self.verify_audit_integrity)
        act_layout.addWidget(btn_verify)

        btn_checkpoint = QPushButton("📌 Экспортировать checkpoint")
        btn_checkpoint.clicked.connect(self.export_checkpoint)
        act_layout.addWidget(btn_checkpoint)

        layout.addWidget(act_box)
        layout.addStretch()

    def setup_inspector_tab(self):
        layout = QVBoxLayout(self.tab_inspector)

        splitter = QSplitter(Qt.Vertical)

        # Верхняя панель: ввод запроса и выбор пресета
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)

        preset_layout = QHBoxLayout()
        preset_layout.addWidget(QLabel("Выбрать тестовый шаблон запроса:"))
        self.combo_presets = QComboBox()
        self.combo_presets.addItem("--- Пользовательский ввод ---", "")
        self.combo_presets.addItem("Легитимный: Выборка студентов кафедры",
                                   "SELECT id, full_name, group_name FROM students WHERE group_name = 'БИБ-21';")
        self.combo_presets.addItem("Легитимный: Запрос данных сотрудника",
                                   "SELECT id, full_name, phone, email FROM teachers WHERE id = 1;")
        self.combo_presets.addItem("Атака SQLi 1: Логическое тождество (Tautology Bypass)",
                                   "SELECT * FROM users WHERE username = 'admin' OR '1'='1' -- AND pass = 'pwd';")
        self.combo_presets.addItem("Атака SQLi 2: Внедрение UNION SELECT для кражи данных",
                                   "SELECT full_name FROM students UNION SELECT passport_encrypted FROM teachers; --")
        self.combo_presets.addItem("Атака SQLi 3: Составной запрос (Stacked Query / DROP)",
                                   "SELECT id FROM teachers; DROP TABLE students; --")
        self.combo_presets.addItem("Атака SQLi 4: Слепая инъекция по времени (Time-Based)",
                                   "SELECT * FROM teachers WHERE id = 1 AND pg_sleep(5);")
        self.combo_presets.addItem("Атака SQLi 5: Попытка чтения системного каталога",
                                   "SELECT table_name FROM information_schema.tables WHERE table_schema='public';")
        self.combo_presets.currentIndexChanged.connect(self.on_preset_selected)
        preset_layout.addWidget(self.combo_presets)
        top_layout.addLayout(preset_layout)

        top_layout.addWidget(QLabel("SQL-запрос к СУБД:"))
        self.txt_query = QTextEdit()
        self.txt_query.setPlaceholderText("Введите SQL-запрос для проверки и выполнения...")
        self.txt_query.setMinimumHeight(80)
        top_layout.addWidget(self.txt_query)

        # Индикатор риска
        top_layout.addWidget(QLabel("Оценка угрозы безопасности:"))
        self.risk_indicator = RiskIndicator()
        top_layout.addWidget(self.risk_indicator)

        self.lbl_verdict = QLabel("Готов к проверке запроса")
        self.lbl_verdict.setStyleSheet("color: #a0aec0; font-style: italic;")
        top_layout.addWidget(self.lbl_verdict)

        btn_row = QHBoxLayout()
        self.btn_inspect = QPushButton("🔍 Анализировать угрозу (WAF / SQLi Inspector)")
        self.btn_inspect.clicked.connect(self.inspect_current_query)
        btn_row.addWidget(self.btn_inspect)

        self.btn_execute = QPushButton("⚡ Пропустить через защитный шлюз и выполнить")
        self.btn_execute.setObjectName("btn_success")
        self.btn_execute.clicked.connect(self.execute_secure_query)
        btn_row.addWidget(self.btn_execute)

        top_layout.addLayout(btn_row)
        splitter.addWidget(top_widget)

        # Нижняя панель: результат выполнения
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.addWidget(QLabel("Результат выполнения запроса (с применением маскирования):"))
        self.table_results = QTableWidget()
        bottom_layout.addWidget(self.table_results)
        splitter.addWidget(bottom_widget)

        layout.addWidget(splitter)

    def setup_audit_tab(self):
        layout = QVBoxLayout(self.tab_audit)

        filter_bar = QHBoxLayout()
        filter_bar.addWidget(QLabel("Фильтр:"))
        self.btn_filter_all = QPushButton("Все события")
        self.btn_filter_all.clicked.connect(lambda: self.load_audit_table(only_incidents=False))
        filter_bar.addWidget(self.btn_filter_all)

        self.btn_filter_inc = QPushButton("Только инциденты ИБ")
        self.btn_filter_inc.setObjectName("btn_danger")
        self.btn_filter_inc.clicked.connect(lambda: self.load_audit_table(only_incidents=True))
        filter_bar.addWidget(self.btn_filter_inc)

        filter_bar.addStretch()
        btn_verify = QPushButton("Проверить целостность (HMAC)")
        btn_verify.clicked.connect(self.verify_audit_integrity)
        filter_bar.addWidget(btn_verify)

        btn_export_journal = QPushButton("💾 Экспорт журнала (JSON)")
        btn_export_journal.clicked.connect(self.export_audit_json)
        filter_bar.addWidget(btn_export_journal)

        btn_import_journal = QPushButton("📁 Импорт журнала (JSON)")
        btn_import_journal.clicked.connect(self.import_audit_json)
        filter_bar.addWidget(btn_import_journal)

        layout.addLayout(filter_bar)

        self.table_audit = QTableWidget()
        self.table_audit.setColumnCount(8)
        self.table_audit.setHorizontalHeaderLabels([
            "ID", "Время", "Пользователь", "IP-адрес", "Операция", "Уровень риска", "Статус", "Запрос"
        ])
        self.table_audit.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        layout.addWidget(self.table_audit)

    def setup_masking_tab(self):
        layout = QVBoxLayout(self.tab_masking)

        gb_demo = QGroupBox("Интерактивный стенд проверки динамического маскирования (DDM)")
        demo_layout = QVBoxLayout(gb_demo)

        h1 = QHBoxLayout()
        h1.addWidget(QLabel("Номер телефона:"))
        self.input_phone = QLineEdit("+7 (916) 123-45-67")
        h1.addWidget(self.input_phone)
        self.lbl_masked_phone = QLabel("Результат маскирования:")
        h1.addWidget(self.lbl_masked_phone)
        demo_layout.addLayout(h1)

        h2 = QHBoxLayout()
        h2.addWidget(QLabel("Электронная почта:"))
        self.input_email = QLineEdit("student.ivanov@university.ru")
        h2.addWidget(self.input_email)
        self.lbl_masked_email = QLabel("Результат маскирования:")
        h2.addWidget(self.lbl_masked_email)
        demo_layout.addLayout(h2)

        h3 = QHBoxLayout()
        h3.addWidget(QLabel("Паспорт РФ:"))
        self.input_passport = QLineEdit("4510 987654")
        h3.addWidget(self.input_passport)
        self.lbl_masked_passport = QLabel("Результат маскирования:")
        h3.addWidget(self.lbl_masked_passport)
        demo_layout.addLayout(h3)

        btn_mask_test = QPushButton("Применить алгоритмы маскирования")
        btn_mask_test.clicked.connect(self.test_masking_fields)
        demo_layout.addWidget(btn_mask_test)

        layout.addWidget(gb_demo)

        # Таблица защищенных данных из базы
        gb_db_data = QGroupBox("Таблица сотрудников (данные с динамическим маскированием)")
        db_layout = QVBoxLayout(gb_db_data)
        self.table_teachers = QTableWidget()
        db_layout.addWidget(self.table_teachers)
        btn_refresh_teach = QPushButton("Загрузить данные из базы")
        btn_refresh_teach.clicked.connect(self.load_teachers_table)
        db_layout.addWidget(btn_refresh_teach)
        layout.addWidget(gb_db_data)

    # --- Обработчики событий ---

    def on_preset_selected(self, idx):
        query = self.combo_presets.currentData()
        if query:
            self.txt_query.setPlainText(query)
            self.inspect_current_query()

    def inspect_current_query(self):
        query = self.txt_query.toPlainText().strip()
        result = self.sqli.inspect_query(query)
        self.risk_indicator.set_risk(result.risk_score)
        self.lbl_verdict.setText(f"Вердикт: {result.explanation}")
        return result

    def execute_secure_query(self):
        query = self.txt_query.toPlainText().strip()
        if not query:
            QMessageBox.warning(self, "Предупреждение", "Введите текст SQL-запроса!")
            return

        # 1. Инспекция безопасности
        result = self.sqli.inspect_query(query)
        self.risk_indicator.set_risk(result.risk_score)
        self.lbl_verdict.setText(f"Вердикт: {result.explanation}")

        # 2. Логирование в аудит
        is_blocked = (result.action == "BLOCK")
        first_word = query.strip().split()[0].upper() if query.strip() else ""
        operation = first_word if first_word in ("SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE",
                                                 "TRUNCATE") else "SELECT"

        if is_blocked or operation == "SELECT":
            self.audit.log_event(
                username=self.current_user.username,
                client_ip=self.current_user.ip_address,
                query=query,
                risk_score=result.risk_score,
                is_blocked=is_blocked,
                incident_type=", ".join(result.attack_categories) if result.attack_categories else None
            )
            self.update_dashboard_metrics()
            self.load_audit_table()

        # 3. Блокировка при угрозе
        if is_blocked:
            QMessageBox.critical(
                self, "Атака заблокирована!",
                f"Запрос заблокирован встроенным экраном баз данных!\n\n"
                f"Уровень риска: {result.risk_score}/100\n"
                f"Категория: {', '.join(result.attack_categories)}\n"
                f"Правила: {', '.join(result.matched_rules)}"
            )
            return

        # После проверки WAF, перед выполнением
        ddl_ops = {"DROP", "ALTER", "CREATE", "TRUNCATE"}
        dml_ops = {"INSERT", "UPDATE", "DELETE"}

        if first_word in ddl_ops and not self.current_user.has_permission(Permission.EXECUTE_DDL):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на выполнение DDL-операций.")
            return
        if first_word in dml_ops and not self.current_user.has_permission(Permission.WRITE_DATA):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на изменение данных.")
            return

        # 4. Выполнение в БД
        try:
            cols, rows = self.db.execute_query(query, self.current_user.department_id, self.current_user.student_id)

            if operation in ("INSERT", "UPDATE", "DELETE"):
                self.audit.reload()
                self.load_audit_table()
                self.update_dashboard_metrics()

            # Применение динамического маскирования в зависимости от роли
            can_see_raw = self.current_user.can_view_sensitive()

            self.table_results.setColumnCount(len(cols))
            self.table_results.setRowCount(len(rows))
            self.table_results.setHorizontalHeaderLabels(cols)

            for r_idx, row in enumerate(rows):
                for c_idx, val in enumerate(row):
                    col_name = cols[c_idx].lower()
                    cell_str = str(val) if val is not None else "NULL"

                    # Маскирование если нет прав
                    if not can_see_raw:
                        if "phone" in col_name:
                            cell_str = self.crypto.mask_phone(cell_str)
                        elif "email" in col_name:
                            cell_str = self.crypto.mask_email(cell_str)
                        elif "passport" in col_name:
                            cell_str = self.crypto.mask_passport(cell_str)
                        elif "salary" in col_name or "scholarship" in col_name:
                            cell_str = self.crypto.mask_salary(cell_str)

                    # Если поле зашифровано и пользователь имеет права
                    if can_see_raw and ("encrypted" in col_name):
                        decrypted = self.crypto.decrypt_field(cell_str)
                        cell_str = f"{decrypted} [Расшифровано]"

                    self.table_results.setItem(r_idx, c_idx, QTableWidgetItem(cell_str))

            self.table_results.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        except Exception as e:
            QMessageBox.critical(self, "Ошибка выполнения SQL", f"Ошибка СУБД: {str(e)}")

    def load_audit_table(self, only_incidents=False):
        if not hasattr(self, "table_audit"):
            return

        self.audit.reload()
        records = self.audit.get_incidents() if only_incidents else self.audit.records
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

            status = "🛑 ЗАБЛОКИРОВАН" if r.is_blocked else "✅ Разрешен"
            self.table_audit.setItem(idx, 6, QTableWidgetItem(status))

            if r.query_text:
                display = r.query_text
            elif r.table_name:
                display = f"{r.operation_type} {r.table_name} (id={r.record_id_ref})"
            else:
                display = r.operation_type
            self.table_audit.setItem(idx, 7, QTableWidgetItem(display))

    def update_dashboard_metrics(self):
        if not hasattr(self, "card_total"):
            return

        total = len(self.audit.records)
        incidents = len(self.audit.get_incidents())
        self.card_total.update_value(str(total))
        self.card_incidents.update_value(str(incidents))

    def verify_audit_integrity(self):
        self.audit.reload()
        corrupted = self.audit.verify_all_records()
        if not corrupted:
            self.card_integrity.update_value("✅")
            QMessageBox.information(
                self, "Проверка целостности",
                "УСПЕШНО!\nЦепочка хешей, HMAC и checkpoint проверены. "
                "Признаков подделки, удаления или переписывания не обнаружено."
            )
        else:
            self.card_integrity.update_value("❌")
            QMessageBox.critical(
                self, "НАРУШЕНИЕ ЦЕЛОСТНОСТИ!",
                f"Обнаружена подделка, удаление или переписывание записей! "
                f"Повреждённые ID: {corrupted}"
            )

    def export_audit_json(self):
        if not self.current_user.has_permission(Permission.EXPORT_INCIDENTS):
            QMessageBox.warning(self, "Доступ запрещён", "Нет прав на экспорт журнала.")
            return
        try:
            self.audit.reload()
        except Exception:
            pass
        json_data = self.audit.export_json()
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Сохранить журнал аудита",
            "audit_logs_backup.json",
            "JSON Files (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(json_data)
            QMessageBox.information(
                self, "Экспорт завершён",
                f"Журнал сохранён:\n{path}\n\nЗаписей: {len(self.audit.records)}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить:\n{e}")

    def import_audit_json(self):
        if not self.current_user.has_permission(Permission.IMPORT_AUDIT_LOGS):
            QMessageBox.warning(
                self, "Доступ запрещён",
                "Импорт журнала недоступен"
            )
            return

        path, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите файл для импорта журнала",
            "",
            "JSON Files (*.json)")
        if not path:
            return

        # Подтверждение
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Question)
        msg.setWindowTitle("Подтверждение импорта")
        msg.setText(
            "Импорт ПОЛНОСТЬЮ ЗАМЕНИТ текущий журнал аудита.\n"
            "Текущие записи будут удалены.\n\nПродолжить?"
        )
        btn_yes = msg.addButton("Да, продолжить", QMessageBox.YesRole)
        btn_no = msg.addButton("Отмена", QMessageBox.NoRole)
        msg.setDefaultButton(btn_no)
        msg.exec()

        if msg.clickedButton() != btn_yes:
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                json_data = f.read()
            count = self.audit.import_from_json(json_data)
            QMessageBox.information(
                self, "Импорт завершён",
                f"Восстановлено записей: {count}\n"
                f"Запускается проверка целостности..."
            )
            self.load_audit_table()
            self.update_dashboard_metrics()
            self.verify_audit_integrity()
        except Exception as e:
            QMessageBox.critical(
                self, "Ошибка импорта",
                f"Не удалось импортировать журнал:\n{e}"
            )

    def test_masking_fields(self):
        phone = self.input_phone.text()
        email = self.input_email.text()
        passport = self.input_passport.text()

        self.lbl_masked_phone.setText(f"Результат: {self.crypto.mask_phone(phone)}")
        self.lbl_masked_email.setText(f"Результат: {self.crypto.mask_email(email)}")
        self.lbl_masked_passport.setText(f"Результат: {self.crypto.mask_passport(passport)}")

    def load_teachers_table(self):
        cols, rows = self.db.execute_query("SELECT id, full_name, phone, email, salary_encrypted FROM teachers",
                                           self.current_user.department_id, self.current_user.student_id)
        self.table_teachers.setColumnCount(len(cols))
        self.table_teachers.setRowCount(len(rows))
        self.table_teachers.setHorizontalHeaderLabels(cols)

        can_see = self.current_user.can_view_sensitive()
        for r_idx, row in enumerate(rows):
            for c_idx, val in enumerate(row):
                cell_str = str(val)
                col_name = cols[c_idx].lower()
                if not can_see:
                    if "phone" in col_name:
                        cell_str = self.crypto.mask_phone(cell_str)
                    elif "email" in col_name:
                        cell_str = self.crypto.mask_email(cell_str)
                    elif "salary" in col_name:
                        cell_str = self.crypto.mask_salary(cell_str)

                if can_see and ("encrypted" in col_name):
                    decrypted = self.crypto.decrypt_field(cell_str)
                    cell_str = f"{decrypted} [Расшифровано]"

                self.table_teachers.setItem(r_idx, c_idx, QTableWidgetItem(cell_str))
        self.table_teachers.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)

    def export_checkpoint(self):
        if not self.audit.records:
            QMessageBox.warning(self, "Нет записей", "Журнал аудита пуст.")
            return
        self.audit.reload()
        corrupted = self.audit.verify_all_records()
        if corrupted:
            QMessageBox.critical(
                self, "Нарушение целостности",
                f"Checkpoint НЕ экспортирован — обнаружены повреждения: {corrupted}\n\n"
                f"Сначала устраните проблему (восстановите из бэкапа)."
            )
            return
        path = self.audit.export_checkpoint()
        QMessageBox.information(self, "Checkpoint сохранён", f"Файл: {path}")

    def closeEvent(self, event):
        try:
            if self.audit.records:
                self.audit.export_checkpoint_safe()
        except Exception:
            pass
        super().closeEvent(event)