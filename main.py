"""
Главная точка входа в программу DBSecGuard (Комплекс защиты баз данных PostgreSQL)
"""
import sys
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / "secrets.env")

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QEventLoop
from core.rbac_manager import RBACManager
from core.db_connector import DBConnector
from gui.login_dialog import LoginDialog
from gui.main_window import MainWindow

def main():

    # Запуск графического интерфейса
    app = QApplication(sys.argv)

    app.setQuitOnLastWindowClosed(False)

    db = DBConnector()
    rbac = RBACManager()

    while True:
        # Аутентификация
        login = LoginDialog(rbac, db_connector = db)
        if login.exec() != LoginDialog.Accepted:
            sys.exit(0)  # пользователь нажал «Отмена»

        # Главное окно
        window = MainWindow(rbac=rbac, current_user=login.session, db_connector=db)
        window.show()

        # Ждать закрытия окна
        loop = QEventLoop()
        window.closed_signal.connect(loop.quit)
        loop.exec()

        if not getattr(window, "logout_requested", False):
            sys.exit(0)

if __name__ == "__main__":
    main()
