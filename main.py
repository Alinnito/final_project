"""
Главная точка входа в программу DBSecGuard (Комплекс защиты баз данных PostgreSQL)
"""
import sys
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / "secrets.env")

from PySide6.QtWidgets import QApplication
from core.rbac_manager import RBACManager
from core.db_connector import DBConnector
from gui.login_dialog import LoginDialog
from gui.main_window import MainWindow

def main():

    # Запуск графического интерфейса
    app = QApplication(sys.argv)

    db = DBConnector()
    rbac = RBACManager()

    login = LoginDialog(rbac, db_connector = db)
    if login.exec() != LoginDialog.Accepted:
        sys.exit(0)  # пользователь нажал «Отмена»

    window = MainWindow(rbac=rbac, current_user=login.session, db_connector=db)
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
