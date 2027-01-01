from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
    QLabel, QPushButton, QMessageBox, QStackedWidget,
)
from PySide6.QtCore import Qt, Signal, QTimer

from core.audit_logger import AuditLogger
from core.rbac_manager import RBACManager, Permission
from core.db_connector import DBConnector

from gui.context import TabContext
from gui.tabs.dashboard_tab import DashboardTab
from gui.tabs.audit_tab import AuditTab
from gui.tabs.users_tab import UsersTab
#from gui.tabs.students_tab import StudentsTab
#from gui.tabs.grades_tab import GradesTab
#from gui.tabs.lessons_tab import LessonsTab
#from gui.tabs.settings_tab import SettingsTab
#from gui.tabs.help_tab import HelpTab
from gui.pages.profile_page import ProfilePage

from gui.styles import DARK_STYLE


class MainWindow(QMainWindow):
    closed_signal = Signal()

    def __init__(self, rbac=None, current_user=None, db_connector=None):
        super().__init__()
        self.logout_requested = False
        self.setWindowTitle("DBSecGuard - Комплексная система защиты баз данных PostgreSQL")
        self.resize(1150, 750)
        self.setStyleSheet(DARK_STYLE)

        self.db = db_connector or DBConnector()
        self.rbac = rbac or RBACManager()

        if current_user is None:
            raise ValueError("Пользователь не найден")
        self.current_user = current_user

        can_view_audit = self.current_user.has_permission(Permission.VIEW_AUDIT_LOGS)
        self._can_verify = self.current_user.has_permission(Permission.VERIFY_AUDIT_INTEGRITY)

        self.audit = AuditLogger(
            db_connector=self.db, load_history=can_view_audit
        )

        # Общий контекст для вкладок
        self.context = TabContext(
            db=self.db,
            current_user=self.current_user,
            audit=self.audit,
        )

        self.init_ui()

        # Отложенная проверка целостности после show()
        if self._can_verify and self.audit.records:
            QTimer.singleShot(0, self._initial_integrity_check)

        # Таймер для сохранения checkpoint
        self._start_checkpoint_timer(self._can_verify)

        # Проверка целостности и Checkpoint при запуске
        if can_view_audit and self.audit.records:
            corrupted = self.audit.verify_all_records()
            if corrupted:
                QMessageBox.warning(
                    self, "Нарушение целостности аудита",
                    f"При запуске обнаружены повреждённые записи: {corrupted}"
                )
            else:
                self.audit.export_checkpoint()

        # Периодический экспорт checkpoint
        self._start_checkpoint_timer(self._can_verify)

    # Интерфейс
    def init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(12, 12, 12, 12)
        main_layout.setSpacing(10)

        # Верхняя панель
        top_bar = QHBoxLayout()
        lbl_brand = QLabel("🛡️ DBSecGuard")
        lbl_brand.setStyleSheet("font-size: 16px; font-weight: bold; color: #00b4d8;")
        top_bar.addWidget(lbl_brand)
        top_bar.addStretch()

        self.lbl_status = QLabel(f"СУБД: {self.db.mode}")
        self.lbl_status.setStyleSheet(
            "color: #a0aec0; font-size: 12px; background: #252a33; "
            "padding: 4px 10px; border-radius: 4px;"
        )
        top_bar.addWidget(self.lbl_status)

        self.btn_profile = QPushButton(
            f"👤 {self.context.get_display_name()} ({self.current_user.role.value})")

        self.btn_profile.setStyleSheet("""
            QPushButton {
                background: transparent; border: none;
                color: #00b4d8; font-size: 12px; font-weight: bold;
                padding: 4px 10px; text-align: left;
            }
            QPushButton:hover { text-decoration: underline; }
        """)
        self.btn_profile.setCursor(Qt.PointingHandCursor)
        self.btn_profile.clicked.connect(self._open_profile_page)
        top_bar.addWidget(self.btn_profile)
        main_layout.addLayout(top_bar)

        # Стек: вкладки - личный кабинет
        self.stack = QStackedWidget()
        main_layout.addWidget(self.stack)

        self.tabs = QTabWidget()
        self.stack.addWidget(self.tabs)

        self._build_tabs()

        # Личный кабинет
        self.profile_page = ProfilePage(self.context, parent=self)
        self.stack.addWidget(self.profile_page)

        # Подключить сигналы
        self.profile_page.back_requested.connect(self._show_tabs)
        self.profile_page.logout_requested.connect(self.logout)

        self.stack.setCurrentIndex(0)

    def _build_tabs(self):
        """Создаёт вкладки по правам роли"""
        u = self.current_user

        if u.has_permission(Permission.VIEW_DASHBOARD):
            self.tabs.addTab(DashboardTab(self.context), "📊 Дашборд безопасности")

        if u.has_permission(Permission.VIEW_AUDIT_LOGS):
            self.tabs.addTab(AuditTab(self.context), "📋 Журнал аудита и инциденты")

        if u.has_permission(Permission.MANAGE_USERS):
            self.tabs.addTab(UsersTab(self.context), "👥 Пользователи")

        '''if u.has_permission(Permission.VIEW_SETTINGS):
            self.tabs.addTab(SettingsTab(self.context), "⚙️ Настройки")

        if u.has_permission(Permission.VIEW_HELP):
            self.tabs.addTab(HelpTab(self.context), "❓ Справка по системе")'''

    # Личный кабинет
    def _open_profile_page(self):
        self.profile_page.refresh()
        self.stack.setCurrentIndex(1)

    def logout(self):
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Question)
        msg.setWindowTitle("Выход из учётной записи")
        msg.setText("Выйти из учётной записи?")
        btn_yes = msg.addButton("Да", QMessageBox.YesRole)
        btn_no = msg.addButton("Нет", QMessageBox.NoRole)
        msg.setDefaultButton(btn_no)
        msg.exec()
        if msg.clickedButton() != btn_yes:
            return
        self.logout_requested = True
        self.close()
        try:
            self.db.close()
        except Exception:
            pass
        self.db.is_connected = False
        self.close()

    def _show_tabs(self):
        """Вернуться к вкладкам"""
        self.stack.setCurrentIndex(0)

    def _start_checkpoint_timer(self, can_verify: bool):
        """Запускает таймер периодического экспорта checkpoint """
        if not can_verify:
            return

        self._checkpoint_timer = QTimer(self)
        self._checkpoint_timer.setInterval(5 * 60 * 1000)  # 5 минут
        self._checkpoint_timer.timeout.connect(self._periodic_checkpoint)
        self._checkpoint_timer.start()

    def _periodic_checkpoint(self):
        """Периодический экспорт checkpoint (только если целостность не нарушена)"""
        try:
            self.audit.reload()  # перечитать журнал из БД (на случай новых записей)
            self.audit.export_checkpoint_safe()
        except Exception:
            pass

    def _initial_integrity_check(self):
        """Проверка целостности при запуске"""
        corrupted = self.audit.verify_all_records()
        if corrupted:
            QMessageBox.warning(
                self, "Нарушение целостности аудита",
                f"При запуске обнаружены повреждённые записи: {corrupted}"
            )
        else:
            self.audit.export_checkpoint()

    def closeEvent(self, event):
        # Остановить таймер checkpoint
        try:
            if self._checkpoint_timer:
                self._checkpoint_timer.stop()
        except Exception:
            pass

        # Финальный checkpoint
        try:
            if self._can_verify and self.audit.records:
                self.audit.export_checkpoint_safe()
        except Exception:
            pass

        # Закрыть сессию в БД
        try:
            sid = getattr(self.current_user, "db_session_id", None)
            if sid:
                self.db.execute_query(
                    "SELECT log_user_session_end(%s)",
                    params=(sid,),
                )
        except Exception:
            pass
        try:
            self.db.close()
        except Exception:
            pass
        self.db.is_connected = False
        super().closeEvent(event)
        self.closed_signal.emit()