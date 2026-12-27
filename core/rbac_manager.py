"""
Модуль управления доступом на основе ролей (Role-Based Access Control - RBAC)
Определяет роли, матрицу полномочий, валидацию сессий пользователей
"""
from enum import Enum
from typing import Dict, Set, Optional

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
    VIEW_INSPECTOR = "view_inspector"
    VIEW_MASKING = "view_masking"
    MANAGE_USERS = "manage_users"
    VIEW_SETTINGS = "view_settings"
    VIEW_STUDENTS = "view_students"
    VIEW_LESSONS = "view_lessons"
    VIEW_GRADES = "view_grades"
    VIEW_HELP = "view_help"

class Role(Enum):
    ADMIN = "admin"
    SECURITY_OFFICER = "security_officer"
    TEACHER = "teacher"
    STUDENT = "student"

ROLE_PERMISSIONS = {
    Role.ADMIN: {
        Permission.READ_PUBLIC,
        Permission.READ_SENSITIVE,
        Permission.WRITE_DATA,
        Permission.EXECUTE_DDL,
        Permission.CONFIGURE_SECURITY,
        Permission.VIEW_AUDIT_LOGS,
        Permission.EXPORT_INCIDENTS,
        Permission.IMPORT_AUDIT_LOGS,
        Permission.IMPORT_DATA,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_INSPECTOR,
        Permission.VIEW_MASKING,
        Permission.MANAGE_USERS,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_STUDENTS,
        Permission.VIEW_LESSONS,
        Permission.VIEW_GRADES,
        Permission.VIEW_HELP,
    },
    Role.SECURITY_OFFICER: {
        Permission.READ_PUBLIC,
        Permission.CONFIGURE_SECURITY,
        Permission.VIEW_AUDIT_LOGS,
        Permission.EXPORT_INCIDENTS,
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_INSPECTOR,
        Permission.VIEW_MASKING,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_HELP,
    },
    Role.TEACHER: {
        Permission.READ_PUBLIC,
        Permission.WRITE_DATA,
        Permission.IMPORT_DATA,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_STUDENTS,
        Permission.VIEW_LESSONS,
        Permission.VIEW_GRADES,
        Permission.VIEW_HELP
    },
    Role.STUDENT: {
        Permission.READ_PUBLIC,
        Permission.VIEW_SETTINGS,
        Permission.VIEW_LESSONS,
        Permission.VIEW_GRADES,
        Permission.VIEW_HELP,
    },
}

class UserSession:
    def __init__(self, username, role, ip_address, department_id=1,
                 teacher_id=None, student_id=None, staff_id=None):
        self.username = username
        self.role = role
        self.ip_address = ip_address
        self.department_id = department_id
        self.teacher_id = teacher_id
        self.student_id = student_id
        self.staff_id = staff_id

    def has_permission(self, perm: Permission) -> bool:
        allowed = ROLE_PERMISSIONS.get(self.role, set())
        return perm in allowed

    def can_view_sensitive(self) -> bool:
        return self.has_permission(Permission.READ_SENSITIVE)

class RBACManager:
    def __init__(self):
        self.active_sessions: Dict[str, UserSession] = {}

    def create_session(self, username, role_str, ip, dept_id=1,
                       teacher_id=None, student_id=None, staff_id=None) -> UserSession:
        try:
            role = Role(role_str.lower())
        except ValueError:
            raise ValueError(f"Неизвестная роль: {role_str}")
        session = UserSession(username, role, ip, dept_id, teacher_id, student_id, staff_id)
        self.active_sessions[username] = session
        return session

    def get_session(self, username: str) -> Optional[UserSession]:
        return self.active_sessions.get(username)

    def check_access(self, username: str, permission: Permission) -> bool:
        session = self.get_session(username)
        if not session:
            return False
        return session.has_permission(permission)