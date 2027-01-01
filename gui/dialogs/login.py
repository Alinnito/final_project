"""
Диалоговое окно аутентификации пользователя
"""
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QMessageBox
)
from PySide6.QtCore import Qt
from PySide6.QtNetwork import QNetworkInterface, QAbstractSocket
from core.db_connector import DBConnector

class LoginDialog(QDialog):
    """Диалог входа: логин, пароль"""

    def __init__(self, rbac_manager, db_connector: DBConnector, parent=None):
        super().__init__(parent)
        self.rbac = rbac_manager
        self.db = db_connector
        self.session = None

        self.setWindowTitle("DBSecGuard - Вход в систему")
        self.setFixedSize(420, 320)
        self.setStyleSheet("""
            QDialog { background-color: #191b1f; }
            QLabel { color: #e0e6ed; font-size: 13px; }
            QLineEdit {
                background-color: #14171c; border: 1px solid #333942;
                border-radius: 4px; color: #ffffff; padding: 6px;
            }
            QLineEdit:focus { border: 1px solid #00b4d8; }
            QPushButton {
                background-color: #007acc; color: white; border: none;
                border-radius: 4px; padding: 8px 15px; font-weight: bold;
            }
            QPushButton:hover { background-color: #0098ff; }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(10)

        title = QLabel("🛡️ DBSecGuard")
        title.setStyleSheet("font-size: 18px; font-weight: bold; color: #00b4d8;")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        subtitle = QLabel("Аутентификация пользователя")
        subtitle.setStyleSheet("color: #a0aec0; font-size: 12px;")
        subtitle.setAlignment(Qt.AlignCenter)
        layout.addWidget(subtitle)

        layout.addWidget(QLabel("Имя пользователя:"))
        self.txt_username = QLineEdit()
        self.txt_username.setPlaceholderText("user")
        layout.addWidget(self.txt_username)

        layout.addWidget(QLabel("Пароль:"))
        self.txt_password = QLineEdit()
        self.txt_password.setEchoMode(QLineEdit.Password)
        self.txt_password.setPlaceholderText("введите пароль")
        self.txt_password.returnPressed.connect(self.try_login)
        layout.addWidget(self.txt_password)

        def get_real_ip():
            for address in QNetworkInterface.allAddresses():
                # IPv4
                if address.protocol() == QAbstractSocket.IPv4Protocol and not address.isLoopback():
                    return address.toString()
            return "127.0.0.1"

        self.txt_ip = QLineEdit(get_real_ip())

        btn_layout = QHBoxLayout()
        self.btn_login = QPushButton("Войти")
        self.btn_login.clicked.connect(self.try_login)
        btn_layout.addWidget(self.btn_login)

        self.btn_cancel = QPushButton("Отмена")
        self.btn_cancel.setStyleSheet("background-color: #444;")
        self.btn_cancel.clicked.connect(self.reject)
        btn_layout.addWidget(self.btn_cancel)

        layout.addLayout(btn_layout)

    def try_login(self):
        username = self.txt_username.text().strip()
        password = self.txt_password.text()
        ip = self.txt_ip.text().strip() or "127.0.0.1"

        if not username or not password:
            QMessageBox.warning(self, "Ошибка", "Введите имя пользователя и пароль.")
            return

        if not self.db.is_connected:
            self.db.init_database()

        if not self.db or not self.db.is_connected:
            QMessageBox.critical(
                self, "Нет подключения к серверу",
                f"Не удалось подключиться к PostgreSQL:\n"
                f"{self.db.config.host}:{self.db.config.port}/{self.db.config.dbname}\n\n"
                f"Проверьте, что сервер запущен и введены корректные данные в config"
            )
            return

        user = self.db.authenticate_user(username, password)
        if not user:
            QMessageBox.critical(self, "Отказ", "Неверный логин или пароль.")
            return

        # Переподключиться под ролью PostgreSQL, соответствующей роли приложения
        try:
            self.db.connect_as_role(user["role"])
        except Exception as e:
            QMessageBox.critical(
                self, "Ошибка подключения",
                f"Не удалось подключиться под ролью PostgreSQL: {e}"
            )
            return

        # Установить контекст сессии для RLS (на всю сессию, is_local=false)
        try:
            self.db.execute_query(
                "SELECT set_config('app.current_department_id', %s, false)",
                params=(str(user["department_id"] or 1),),
            )
            self.db.execute_query(
                "SELECT set_config('app.current_username', %s, false)",
                params=(user["username"],),
            )
        except Exception as e:
            QMessageBox.critical(self, "Ошибка контекста", str(e))
            return

        # Записать вход в user_sessions
        try:
            _, rows = self.db.execute_query(
                "SELECT log_user_session_start(%s, %s::inet)",
                params=(user["user_id"], ip),
            )
            db_session_id = rows[0][0] if rows else None
        except Exception as e:
            QMessageBox.critical(self, "Ошибка сессии", str(e))
            return

        self.session = self.rbac.create_session(
            user["username"], user["role"], ip, user["department_id"],
            teacher_id=user.get("teacher_id"),
            student_id=user.get("student_id"),
            employee_id=user.get("employee_id"),
            db_session_id=db_session_id,
        )
        self.accept()