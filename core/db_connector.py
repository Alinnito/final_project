"""
Модуль подключения к базе данных (Database Connector)
Обеспечивает работу с PostgreSQL
для демонстрации работы комплекса в любой среде (например, без запущенного локального сервера СУБД)
"""
import os
from typing import List, Tuple, Optional
from core.config import DatabaseConfig
from core.crypto_engine import CryptoEngine
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ROLE_TO_DB_USER = {
    "admin": ("db_admin", "admin_password"),
    "security_officer": ("db_security_officer", "security_officer_password"),
    "teacher": ("db_teacher", "teacher_password"),
    "student": ("db_student", "student_password"),
}

class DBConnector:
    def __init__(self, config: Optional[DatabaseConfig] = None, crypto: Optional[CryptoEngine] = None):
        self.config = config or DatabaseConfig()
        self.crypto = crypto or CryptoEngine()
        self.is_connected = False
        self.mode = "PostgreSQL"
        self.conn = None
        #self.init_database()

    def init_database(self):
        """Подключается к PostgreSQL под служебной ролью"""
        try:
            import psycopg2
            self.conn = psycopg2.connect(
                host=self.config.host,
                port=self.config.port,
                dbname=self.config.dbname,
                user=self.config.user,
                password=self.config.password,
                connect_timeout=2
            )
            self.mode = f"PostgreSQL ({self.config.host}:{self.config.port}/{self.config.dbname}) as {self.config.user}"
            self.is_connected = True
        except Exception:
            self.conn = None
            self.mode = "PostgreSQL (нет подключения)"
            self.is_connected = False

    def connect_as_role(self, role_code: str):
        """
        Переподключается к PostgreSQL под ролью, соответствующей роли приложения.
        role_code — значение Role.value ("admin", "security_officer", ...)
        """
        if role_code not in ROLE_TO_DB_USER:
            raise ValueError(f"Неизвестная роль: {role_code}")

        db_user, pwd_attr = ROLE_TO_DB_USER[role_code]
        password = getattr(self.config, pwd_attr)
        if not password:
            raise ValueError(
                f"Не задан пароль для роли {db_user}. "
                f"Установите переменную окружения для {pwd_attr} в secrets.env."
            )

        import psycopg2
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass

        self.conn = psycopg2.connect(
            host=self.config.host,
            port=self.config.port,
            dbname=self.config.dbname,
            user=db_user,
            password=password,
            connect_timeout=2
        )
        self.mode = f"PostgreSQL ({self.config.host}:{self.config.port}/{self.config.dbname}) as {db_user}"
        self.is_connected = True

    def authenticate_user(self, username: str, password: str):
        """Проверяет логин/пароль по таблице users. Возвращает dict или None"""
        if not self.conn:
            return None
        try:
            ph = PasswordHasher()
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT u.username, u.password_hash, r.code, "
                "COALESCE(t.department_id, s.department_id, st.department_id) AS department_id, "
                "u.teacher_id, u.student_id, u.staff_id "
                "FROM users u "
                "JOIN roles r ON u.role_id = r.id "
                "LEFT JOIN teachers t ON u.teacher_id = t.id "
                "LEFT JOIN students s ON u.student_id = s.id "
                "LEFT JOIN staff st ON u.staff_id = st.id "
                "WHERE u.username = %s AND u.is_active = TRUE",
                (username,)
            )
            row = cursor.fetchone()
            if not row:
                return None

            stored_hash = row[1]
            try:
                ph.verify(stored_hash, password)
            except VerifyMismatchError:
                return None

            return {
                "username": row[0],
                "role": row[2],
                "department_id": row[3],
                "teacher_id": row[4],
                "student_id": row[5],
                "staff_id": row[6],
            }
        except Exception:
            return None

    def execute_query(self, query: str, department_id: Optional[int] = None, student_id: Optional[int] = None,
                      username: Optional[str] = None, params: Optional[tuple] = None):
        """
        Выполняет SQL-запрос.
        Если передан department_id — устанавливает контекст RLS
        (app.current_department_id) в рамках текущей транзакции через SET LOCAL.
        Контекст автоматически очищается после COMMIT/ROLLBACK.
        """
        try:
            cursor = self.conn.cursor()
            if department_id is not None:
                cursor.execute("BEGIN")
                cursor.execute(
                    "SELECT set_config('app.current_department_id', %s, true)",
                    (str(department_id),)
                )
                if student_id is not None:
                    cursor.execute(
                        "SELECT set_config('app.current_student_id', %s, true)",
                        (str(student_id),)
                    )
            if username is not None:
                cursor.execute("SELECT set_config('app.current_username', %s, true)",
                               (username,))

            if params:
                cursor.execute(query, params)
            else:
                cursor.execute(query)

            if cursor.description:
                columns = [desc[0] for desc in cursor.description]
                rows = cursor.fetchall()
                self.conn.commit()
                return columns, rows
            self.conn.commit()
            return ["Результат"], [("Операция успешно завершена",)]
        except Exception:
            self.conn.rollback()
            raise

    def execute_transaction(self, queries_with_params):
        """Выполняет список (query, params) в одной транзакции. Возвращает результаты"""
        cursor = self.conn.cursor()
        results = []
        try:
            for query, params in queries_with_params:
                cursor.execute(query, params)
                if cursor.description:
                    results.append(cursor.fetchall())
                else:
                    results.append(None)
            self.conn.commit()
            return results
        except Exception:
            self.conn.rollback()
            raise

    def close(self):
        if self.conn:
            self.conn.close()
