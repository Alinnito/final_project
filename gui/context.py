"""
Общий контекст для вкладок и диалогов
Содержит ссылки на общие объекты
"""
from dataclasses import dataclass
from typing import Optional

from core.audit_logger import AuditLogger
from core.db_connector import DBConnector
from core.rbac_manager import UserSession

@dataclass
class TabContext:
    db: DBConnector
    current_user: UserSession
    audit: Optional[AuditLogger] = None

    def get_display_name(self) -> str:
        """ФИО пользователя (teacher/student/employee) или username."""
        u = self.current_user
        is_operator = (u.role.value == "db_operator")
        try:
            if u.teacher_id:
                table = "teachers" if is_operator else "teachers_masked"
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM {table} WHERE id = %s",
                    department_id=u.department_id,
                    params=(u.teacher_id,),
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
            if u.student_id:
                table = "students" if is_operator else "students_masked"
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM {table} WHERE id = %s",
                    department_id=u.department_id,
                    student_id=u.student_id,
                    params=(u.student_id,),
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
            if u.employee_id:
                table = "employees" if is_operator else "employees_masked"
                _, rows = self.db.execute_query(
                    f"SELECT last_name, first_name, middle_name FROM {table} WHERE id = %s",
                    department_id=u.department_id,
                    params=(u.employee_id,),
                )
                if rows:
                    return " ".join(p for p in rows[0] if p)
        except Exception:
            pass
        return u.username