"""Вкладка Пользователи"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox, QDialog, QFormLayout,
    QLineEdit, QComboBox, QDateEdit,
)
from PySide6.QtCore import QDate
from PySide6.QtGui import QColor
from argon2 import PasswordHasher
import secrets
from typing import Optional

from gui.context import TabContext

class UsersTab(QWidget):
    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        layout = QVBoxLayout(self)

        btn_bar = QHBoxLayout()
        btn_add = QPushButton("Добавить пользователя")
        btn_add.clicked.connect(self._open_add_user_dialog)
        btn_bar.addWidget(btn_add)

        btn_refresh = QPushButton("Обновить")
        btn_refresh.clicked.connect(self.refresh)
        btn_bar.addWidget(btn_refresh)

        btn_bar.addStretch()

        btn_deactivate = QPushButton("Деактивировать")
        btn_deactivate.setObjectName("btn_danger")
        btn_deactivate.clicked.connect(self._deactivate_selected_user)
        btn_bar.addWidget(btn_deactivate)

        btn_activate = QPushButton("Активировать")
        btn_activate.setObjectName("btn_success")
        btn_activate.clicked.connect(self._activate_selected_user)
        btn_bar.addWidget(btn_activate)

        btn_reset = QPushButton("Сбросить пароль")
        btn_reset.clicked.connect(self._reset_selected_user_password)
        btn_bar.addWidget(btn_reset)

        layout.addLayout(btn_bar)

        self.table_users = QTableWidget()
        self.table_users.setColumnCount(4)
        self.table_users.setHorizontalHeaderLabels([
            "ID", "Логин", "Роль", "Активен",
        ])
        self.table_users.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_users.setSelectionMode(QTableWidget.SingleSelection)
        self.table_users.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_users.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table_users.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        layout.addWidget(self.table_users)

    # Загрузка
    def refresh(self):
        try:
            _, rows = self.context.db.execute_query(
                "SELECT u.id, u.username, r.code AS role, u.is_active "
                "FROM users u "
                "JOIN roles r ON u.role_id = r.id "
                "ORDER BY u.id",
                department_id=self.context.current_user.department_id,
            )
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось загрузить:\n{e}")
            return

        self.table_users.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            for c_idx, val in enumerate(row):
                if c_idx == 4:
                    text = "Да" if val else "Нет"
                else:
                    text = str(val) if val is not None else "-"
                item = QTableWidgetItem(text)
                if c_idx == 4 and val:
                    item.setForeground(QColor("#2a9d8f"))
                self.table_users.setItem(r_idx, c_idx, item)

    # Выбор
    def _get_selected_username(self) -> Optional[str]:
        row = self.table_users.currentRow()
        if row < 0:
            return None
        item = self.table_users.item(row, 1)
        return item.text() if item else None

    def _deactivate_selected_user(self):
        username = self._get_selected_username()
        if not username:
            QMessageBox.warning(self, "Не выбрано", "Выберите пользователя")
            return
        if username == self.context.current_user.username:
            QMessageBox.warning(self, "Ошибка", "Нельзя деактивировать себя")
            return
        try:
            self.context.db.execute_query(
                "UPDATE users SET is_active = FALSE WHERE username = %s",
                department_id=self.context.current_user.department_id,
                params=(username,),
            )
            QMessageBox.information(self, "Готово", f"{username} деактивирован")
            self.refresh()
        except Exception as e:
            try:
                self.context.db.conn.rollback()
            except Exception:
                pass
            QMessageBox.critical(self, "Ошибка", str(e))

    def _activate_selected_user(self):
        username = self._get_selected_username()
        if not username:
            QMessageBox.warning(self, "Не выбрано", "Выберите пользователя")
            return
        try:
            self.context.db.execute_query(
                "UPDATE users SET is_active = TRUE WHERE username = %s",
                department_id=self.context.current_user.department_id,
                params=(username,),
            )
            QMessageBox.information(self, "Готово", f"{username} активирован")
            self.refresh()
        except Exception as e:
            try:
                self.context.db.conn.rollback()
            except Exception:
                pass
            QMessageBox.critical(self, "Ошибка", str(e))

    def _reset_selected_user_password(self):
        username = self._get_selected_username()
        if not username:
            QMessageBox.warning(self, "Не выбрано", "Выберите пользователя")
            return

        new_pwd = "Temp" + secrets.token_hex(4)
        try:
            ph = PasswordHasher()
            new_hash = ph.hash(new_pwd)
            _, rows = self.context.db.execute_query(
                "SELECT update_any_password(%s, %s)",
                department_id=self.context.current_user.department_id,
                params=(username, new_hash),
            )
            if rows and rows[0][0]:
                QMessageBox.information(
                    self, "Пароль сброшен",
                    f"Пользователь: {username}\nВременный пароль: {new_pwd}"
                )
            else:
                QMessageBox.warning(self, "Ошибка", "Не удалось сбросить пароль")
        except Exception as e:
            try:
                self.context.db.conn.rollback()
            except Exception:
                pass
            QMessageBox.critical(self, "Ошибка", str(e))

    # Добавление
    def _open_add_user_dialog(self):
        try:
            _, roles_rows = self.context.db.execute_query(
                "SELECT id, code FROM roles ORDER BY id",
                department_id=self.context.current_user.department_id,
            )
            _, deps_rows = self.context.db.execute_query(
                "SELECT id, name FROM departments ORDER BY id",
                department_id=self.context.current_user.department_id,
            )
            _, pos_rows = self.context.db.execute_query(
                "SELECT id, title FROM positions ORDER BY id",
                department_id=self.context.current_user.department_id,
            )
            _, groups_rows = self.context.db.execute_query(
                "SELECT id, name FROM groups ORDER BY name",
                department_id=self.context.current_user.department_id,
            )
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Справочники:\n{e}")
            return

        dlg = QDialog(self)
        dlg.setWindowTitle("Добавить пользователя")
        dlg.setMinimumWidth(480)
        dlg.setStyleSheet(self.styleSheet())

        main_lay = QVBoxLayout(dlg)
        main_lay.setSpacing(10)

        form_account = QFormLayout()
        txt_username = QLineEdit()
        txt_password = QLineEdit()
        txt_password.setEchoMode(QLineEdit.Password)
        cmb_role = QComboBox()
        for rid, code in roles_rows:
            cmb_role.addItem(code, rid)

        form_account.addRow("Логин:", txt_username)
        form_account.addRow("Пароль:", txt_password)
        form_account.addRow("Роль:", cmb_role)
        main_lay.addLayout(form_account)

        profile_container = QWidget()
        profile_layout = QVBoxLayout(profile_container)
        profile_layout.setContentsMargins(0, 0, 0, 0)
        main_lay.addWidget(profile_container)

        profile_fields = {}

        def _make_combo(rows):
            cmb = QComboBox()
            cmb.addItem("не выбрано", None)
            for rid, name in rows:
                cmb.addItem(name, rid)
            return cmb

        def rebuild_profile_fields():
            while profile_layout.count():
                item = profile_layout.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
            profile_fields.clear()

            role_code = cmb_role.currentText()
            f = QFormLayout()
            profile_widget = QWidget()
            profile_widget.setLayout(f)

            profile_fields["last_name"] = QLineEdit()
            profile_fields["first_name"] = QLineEdit()
            profile_fields["middle_name"] = QLineEdit()
            profile_fields["phone"] = QLineEdit()
            profile_fields["email"] = QLineEdit()
            profile_fields["department_id"] = _make_combo(deps_rows)
            f.addRow("Фамилия:", profile_fields["last_name"])
            f.addRow("Имя:", profile_fields["first_name"])
            f.addRow("Отчество:", profile_fields["middle_name"])
            f.addRow("Телефон:", profile_fields["phone"])
            f.addRow("Email:", profile_fields["email"])
            f.addRow("Подразделение:", profile_fields["department_id"])

            if role_code == "teacher":
                profile_fields["passport"] = QLineEdit()
                profile_fields["salary"] = QLineEdit()
                profile_fields["position_id"] = _make_combo(pos_rows)
                profile_fields["hire_date"] = QDateEdit(QDate.currentDate())
                profile_fields["hire_date"].setCalendarPopup(True)
                f.addRow("Паспорт:", profile_fields["passport"])
                f.addRow("Оклад:", profile_fields["salary"])
                f.addRow("Должность:", profile_fields["position_id"])
                f.addRow("Дата приёма:", profile_fields["hire_date"])

            elif role_code == "student":
                profile_fields["group_id"] = _make_combo(groups_rows)
                profile_fields["passport"] = QLineEdit()
                profile_fields["scholarship"] = QLineEdit()
                f.addRow("Группа:", profile_fields["group_id"])
                f.addRow("Паспорт:", profile_fields["passport"])
                f.addRow("Стипендия:", profile_fields["scholarship"])

            elif role_code in ("admin", "security_officer"):
                profile_fields["position_id"] = _make_combo(pos_rows)
                profile_fields["hire_date"] = QDateEdit(QDate.currentDate())
                profile_fields["hire_date"].setCalendarPopup(True)
                f.addRow("Должность:", profile_fields["position_id"])
                f.addRow("Дата приёма:", profile_fields["hire_date"])

            profile_layout.addWidget(profile_widget)

        cmb_role.currentIndexChanged.connect(lambda _: rebuild_profile_fields())
        rebuild_profile_fields()

        btn_bar = QHBoxLayout()
        btn_ok = QPushButton("Создать")
        btn_cancel = QPushButton("Отмена")
        btn_cancel.setStyleSheet("background-color: #444;")
        btn_bar.addWidget(btn_ok)
        btn_bar.addWidget(btn_cancel)
        main_lay.addLayout(btn_bar)

        def create_user():
            username = txt_username.text().strip()
            password = txt_password.text()
            role_id = cmb_role.currentData()
            role_code = cmb_role.currentText()

            if not username or not password:
                QMessageBox.warning(dlg, "Ошибка", "Введите логин и пароль")
                return
            if len(password) < 4:
                QMessageBox.warning(dlg, "Ошибка", "Пароль не короче 4 символов")
                return

            last_name = profile_fields["last_name"].text().strip()
            first_name = profile_fields["first_name"].text().strip()
            middle_name = profile_fields["middle_name"].text().strip()
            phone = profile_fields["phone"].text().strip()
            email = profile_fields["email"].text().strip()
            dept_id = profile_fields["department_id"].currentData()

            if not last_name or not first_name:
                if not last_name:
                    QMessageBox.warning(dlg, "Ошибка", "Введите Фамилию")
                    return
                if not first_name:
                    QMessageBox.warning(dlg, "Ошибка", "Введите Имя")
                    return

            try:
                ph = PasswordHasher()
                new_hash = ph.hash(password)

                if role_code == "teacher":
                    passport = profile_fields["passport"].text().strip()
                    salary = profile_fields["salary"].text().strip()
                    position_id = profile_fields["position_id"].currentData()
                    hire_date = profile_fields["hire_date"].date().toString("yyyy-MM-dd")

                    if not passport or not salary:
                        QMessageBox.warning(dlg, "Ошибка", "Заполните паспорт и оклад")
                        return
                    if not position_id:
                        QMessageBox.warning(dlg, "Ошибка", "Выберите должность")
                        return

                    passport_enc = self.context.crypto.encrypt_field(passport)
                    salary_enc = self.context.crypto.encrypt_field(salary)

                    profile_query = (
                        "INSERT INTO teachers "
                        "(last_name, first_name, middle_name, passport_encrypted, phone, email, salary_encrypted, "
                        " department_id, position_id, hire_date) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
                    )
                    profile_params = (
                        last_name, first_name, middle_name, passport_enc, phone, email, salary_enc,
                        dept_id, position_id, hire_date,
                    )
                    user_col = "teacher_id"

                elif role_code == "student":
                    group_id = profile_fields["group_id"].currentData()
                    passport = profile_fields["passport"].text().strip()
                    scholarship = profile_fields["scholarship"].text().strip()

                    if not group_id:
                        QMessageBox.warning(dlg, "Ошибка", "Выберите группу")
                        return
                    if not passport or not scholarship:
                        QMessageBox.warning(dlg, "Ошибка", "Заполните паспорт и стипендию")
                        return

                    passport_enc = self.context.crypto.encrypt_field(passport)
                    scholarship_enc = self.context.crypto.encrypt_field(scholarship)

                    profile_query = (
                        "INSERT INTO students "
                        "(last_name, first_name, middle_name, group_id, passport_encrypted, phone, email, "
                        " scholarship_encrypted, department_id) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
                    )
                    profile_params = (
                        last_name, first_name, middle_name, group_id, passport_enc, phone, email,
                        scholarship_enc, dept_id,
                    )
                    user_col = "student_id"

                else:  # admin, security_officer
                    position_id = profile_fields["position_id"].currentData()
                    hire_date = profile_fields["hire_date"].date().toString("yyyy-MM-dd")
                    if not position_id:
                        QMessageBox.warning(dlg, "Ошибка", "Выберите должность")
                        return

                    profile_query = (
                        "INSERT INTO staff "
                        "(last_name, first_name, middle_name, position_id, department_id, phone, email, hire_date) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
                    )
                    profile_params = (
                        last_name, first_name, middle_name, position_id, dept_id, phone, email, hire_date,
                    )
                    user_col = "staff_id"

                # Проверка уникальности username
                _, existing = self.context.db.execute_query(
                    "SELECT 1 FROM users WHERE username = %s",
                    department_id=self.context.current_user.department_id,
                    params=(username,),
                )
                if existing:
                    QMessageBox.warning(dlg, "Ошибка", f"Логин '{username}' уже существует")
                    return

                # Атомарная транзакция (2 INSERT)
                cursor = self.context.db.conn.cursor()
                try:
                    cursor.execute("BEGIN")
                    cursor.execute(
                        "SELECT set_config('app.current_department_id', %s, true)",
                        (str(self.context.current_user.department_id),),
                    )
                    cursor.execute(profile_query, profile_params)
                    profile_id = cursor.fetchone()[0]
                    cursor.execute(
                        f"INSERT INTO users (username, password_hash, role_id, {user_col}) "
                        f"VALUES (%s, %s, %s, %s)",
                        (username, new_hash, role_id, profile_id),
                    )
                    self.context.db.conn.commit()
                except Exception:
                    self.context.db.conn.rollback()
                    raise

                QMessageBox.information(
                    dlg, "Готово",
                    f"Пользователь {username} создан\n"
                    f"Профиль: id={profile_id} ({role_code})"
                )
                dlg.accept()
                self.refresh()

            except Exception as e:
                try:
                    self.context.db.conn.rollback()
                except Exception:
                    pass
                QMessageBox.critical(dlg, "Ошибка", f"Не удалось создать:\n{e}")

        btn_ok.clicked.connect(create_user)
        btn_cancel.clicked.connect(dlg.reject)
        dlg.exec()