"""
Модуль управления доступом на основе ролей (Role-Based Access Control - RBAC)
Определяет роли, матрицу полномочий, валидацию сессий пользователей
"""
from enum import Enum
from typing import Dict, Optional

class Permission(Enum):
    READ_PUBLIC = "read_public"
    READ_SENSITIVE = "read_sensitive"
    WRITE_DATA = "write_data"
    EXECUTE_DDL = "execute_ddl"
    CONFIGURE_SECURITY = "configure_security"
    VIEW_AUDIT_LOGS = "view_audit_logs"
    EXPORT_INCIDENTS = "export_incidents"
    IMPORT_AUDIT_LOGS = "import_audit_logs"
    IMPORT_DATA = "import_data"

    # Просмотр форм
    VIEW_DASHBOARD = "view_dashboard"
    MANAGE_USERS = "manage_users"
    VIEW_SETTINGS = "view_settings"
    VIEW_STUDENTS = "view_students"
    VIEW_LESSONS = "view_lessons"
    VIEW_GRADES = "view_grades"
    VIEW_HELP = "view_help"

class Role(Enum):
    AUDITOR = "db_auditor"
    SECURITY_ADMIN = "db_security_admin"
    REFERENCE_ADMIN  = "db_reference_admin"
    OPERATOR = "db_operator"

ROLE_PERMISSIONS = {
    Role.REFERENCE_ADMIN : {
        Permission.READ_PUBLIC,
        Permission.WRITE_DATA,
        Permission.VIEW_AUDIT_LOGS,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_HELP,
    },
    Role.SECURITY_ADMIN: {
        Permission.READ_PUBLIC,
        Permission.CONFIGURE_SECURITY,
        Permission.VIEW_AUDIT_LOGS,
        Permission.EXPORT_INCIDENTS,
        Permission.VIEW_DASHBOARD,
        Permission.MANAGE_USERS,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_HELP,
    },
    Role.OPERATOR: {
        Permission.READ_PUBLIC,
        Permission.WRITE_DATA,
        Permission.IMPORT_DATA,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_GRADES,
        Permission.VIEW_HELP
    },
    Role.AUDITOR: {
        Permission.READ_PUBLIC,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_AUDIT_LOGS,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_HELP,
    },
}

class UserSession:
    def __init__(self, username, role, ip_address, department_id=1,
                 teacher_id=None, student_id=None, employee_id=None,
                 db_session_id=None):
        self.username = username
        self.role = role
        self.ip_address = ip_address
        self.department_id = department_id
        self.teacher_id = teacher_id
        self.student_id = student_id
        self.employee_id = employee_id
        self.db_session_id = db_session_id

    def has_permission(self, perm: Permission) -> bool:
        allowed = ROLE_PERMISSIONS.get(self.role, set())
        return perm in allowed

    def can_view_sensitive(self) -> bool:
        return self.has_permission(Permission.READ_SENSITIVE)

class RBACManager:
    def __init__(self):
        self.active_sessions: Dict[str, UserSession] = {}

    def create_session(self, username, role_str, ip, dept_id=1,
                       teacher_id=None, student_id=None, employee_id=None,
                       db_session_id=None) -> UserSession:
        try:
            role = Role(role_str.lower())
        except ValueError:
            raise ValueError(f"Неизвестная роль: {role_str}")
        session = UserSession(username, role, ip, dept_id, teacher_id, student_id, employee_id, db_session_id)
        self.active_sessions[username] = session
        return session

    def get_session(self, username: str) -> Optional[UserSession]:
        return self.active_sessions.get(username)

    def check_access(self, username: str, permission: Permission) -> bool:
        session = self.get_session(username)
        if not session:
            return False
        return session.has_permission(permission)