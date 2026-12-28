"""
Общий контекст для вкладок и диалогов
Содержит ссылки на общие объекты
"""
from dataclasses import dataclass
from typing import Optional

from core.crypto_engine import CryptoEngine
from core.sqli_detector import SQLiDetector
from core.audit_logger import AuditLogger
from core.db_connector import DBConnector
from core.rbac_manager import UserSession

@dataclass
class TabContext:
    db: DBConnector
    current_user: UserSession
    crypto: CryptoEngine
    audit: Optional[AuditLogger] = None
    sqli: Optional[SQLiDetector] = None

    def get_display_name(self) -> str:
        """ФИО пользователя (teacher/student/staff) или username."""
        u = self.current_user
        try:
            if u.teacher_id:
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM teachers WHERE id = {u.teacher_id}",
                    department_id=u.department_id,
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
            if u.student_id:
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM students WHERE id = {u.student_id}",
                    department_id=u.department_id,
                    student_id=u.student_id,
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
            if u.staff_id:
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM staff WHERE id = {u.staff_id}",
                    department_id=u.department_id,
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
        except Exception:
            pass
        return u.username