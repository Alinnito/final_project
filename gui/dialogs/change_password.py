"""Диалоговое окно смены пароля"""
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QMessageBox,
)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from gui.context import TabContext

class ChangePasswordDialog(QDialog):
    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self.setWindowTitle("Смена пароля")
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
                border-radius: 4px; padding: 7px 15px; font-weight: bold;
            }
            QPushButton:hover { background-color: #0098ff; }
            QMessageBox QLabel { color: #000000; }
        """)
        self._build_ui()

    def _build_ui(self):
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(10)

        title = QLabel("Смена пароля")
        title.setStyleSheet("font-size: 16px; font-weight: bold; color: #00b4d8;")
        lay.addWidget(title)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Текущий пароль:"))
        self.txt_old = QLineEdit()
        self.txt_old.setEchoMode(QLineEdit.Password)
        row1.addWidget(self.txt_old)
        lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Новый пароль:"))
        self.txt_new = QLineEdit()
        self.txt_new.setEchoMode(QLineEdit.Password)
        row2.addWidget(self.txt_new)
        lay.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Повторите новый:"))
        self.txt_confirm = QLineEdit()
        self.txt_confirm.setEchoMode(QLineEdit.Password)
        row3.addWidget(self.txt_confirm)
        lay.addLayout(row3)

        btn_save = QPushButton("Сменить пароль")
        btn_save.clicked.connect(self._change_password)
        lay.addWidget(btn_save)

        btn_cancel = QPushButton("Отмена")
        btn_cancel.setStyleSheet("background-color: #444;")
        btn_cancel.clicked.connect(self.reject)
        lay.addWidget(btn_cancel)

    def _change_password(self):
        old = self.txt_old.text()
        new = self.txt_new.text()
        confirm = self.txt_confirm.text()

        if not old or not new:
            QMessageBox.warning(self, "Ошибка", "Заполните все поля")
            return
        if new != confirm:
            QMessageBox.warning(self, "Ошибка", "Пароль и подтверждение не совпадают")
            return
        if len(new) < 4:
            QMessageBox.warning(self, "Ошибка", "Пароль не короче 4 символов")
            return
        if old == new:
            QMessageBox.warning(self, "Ошибка", "Новый пароль совпадает с текущим")
            return

        u = self.context.current_user
        try:
            ph = PasswordHasher()
            _, rows = self.context.db.execute_query(
                "SELECT get_own_password_hash()",
                department_id=u.department_id,
                student_id=u.student_id,
                username=u.username,
            )
            if not rows or not rows[0][0]:
                QMessageBox.warning(self, "Ошибка", "Пользователь не найден")
                return
            try:
                ph.verify(rows[0][0], old)
            except VerifyMismatchError:
                QMessageBox.warning(self, "Ошибка", "Неверный текущий пароль")
                return

            new_hash = ph.hash(new)
            _, rows = self.context.db.execute_query(
                "SELECT update_own_password(%s)",
                department_id=u.department_id,
                student_id=u.student_id,
                username=u.username,
                params=(new_hash,),
            )
            if rows and rows[0][0]:
                QMessageBox.information(self, "Готово", "Пароль изменён")
                self.accept()
            else:
                QMessageBox.warning(self, "Ошибка", "Не удалось обновить")
        except Exception as e:
            try:
                self.context.db.conn.rollback()
            except Exception:
                pass
            QMessageBox.critical(self, "Ошибка", f"Не удалось сменить пароль:\n{e}")