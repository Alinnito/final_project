"""Страница Личный кабинет"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QFormLayout, QGroupBox,
    QLabel, QPushButton
)
from PySide6.QtCore import Signal

from gui.context import TabContext
from gui.dialogs import ChangePasswordDialog

class ProfilePage(QWidget):
    back_requested = Signal() # Назад
    logout_requested = Signal() # Выйти

    def __init__(self, context: TabContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        title = QLabel("Личный кабинет")
        title.setStyleSheet("font-size: 20px; font-weight: bold; color: #00b4d8;")
        layout.addWidget(title)

        gb_info = QGroupBox("Информация о пользователе")
        form = QFormLayout(gb_info)
        self.lbl_username = QLabel()
        self.lbl_fullname = QLabel()
        self.lbl_role = QLabel()
        form.addRow("Логин:", self.lbl_username)
        form.addRow("ФИО:", self.lbl_fullname)
        form.addRow("Роль:", self.lbl_role)

        self.lbl_teacher_id = None
        self.lbl_student_id = None
        self.lbl_employee_id = None

        u = self.context.current_user
        if u.teacher_id:
            self.lbl_teacher_id = QLabel()
            form.addRow("ID преподавателя:", self.lbl_teacher_id)
        elif u.student_id:
            self.lbl_student_id = QLabel()
            form.addRow("ID студента:", self.lbl_student_id)
        elif u.employee_id:
            self.lbl_employee_id = QLabel()
            form.addRow("ID сотрудника:", self.lbl_employee_id)

        self.lbl_ip = QLabel()
        form.addRow("IP-адрес:", self.lbl_ip)
        layout.addWidget(gb_info)

        btn_change = QPushButton("Сменить пароль")
        btn_change.clicked.connect(self._open_change_password)
        layout.addWidget(btn_change)

        btn_back = QPushButton("Назад")
        btn_back.setStyleSheet("background-color: #444;")
        btn_back.clicked.connect(self.back_requested.emit)
        layout.addWidget(btn_back)

        btn_logout = QPushButton("Выйти из учётной записи")
        btn_logout.setStyleSheet("background-color: #e63946;")
        btn_logout.clicked.connect(self.logout_requested.emit)
        layout.addWidget(btn_logout)

        layout.addStretch()

    def refresh(self):
        u = self.context.current_user
        self.lbl_username.setText(u.username)
        self.lbl_fullname.setText(self.context.get_display_name())
        self.lbl_role.setText(u.role.value)
        if self.lbl_teacher_id is not None:
            self.lbl_teacher_id.setText(str(u.teacher_id))
        if self.lbl_student_id is not None:
            self.lbl_student_id.setText(str(u.student_id))
        if self.lbl_employee_id is not None:
            self.lbl_employee_id.setText(str(u.employee_id))
        self.lbl_ip.setText(u.ip_address)

    def _open_change_password(self):
        dlg = ChangePasswordDialog(self.context, parent=self)
        dlg.exec()
