"""
Activity monitoring utilities — record system/file events and audit log entries.
"""
from datetime import datetime
from flask import request as flask_request
from app.extensions import db
from app.models.activity import FileActivity, SystemActivity
from app.models.alert import AuditLog

SENSITIVE_PATHS = [
    '/etc/passwd', '/etc/shadow', 'C:\\Windows\\System32',
    'payroll', 'salary', 'confidential', 'secret', 'private',
    'password', 'credentials', 'backup', '.ssh', 'id_rsa',
]

SENSITIVE_EXTENSIONS = ['.key', '.pem', '.pfx', '.p12', '.kdb', '.kdbx']


def is_sensitive(file_path: str) -> bool:
    lower = file_path.lower()
    for kw in SENSITIVE_PATHS:
        if kw.lower() in lower:
            return True
    for ext in SENSITIVE_EXTENSIONS:
        if lower.endswith(ext):
            return True
    return False


def is_off_hours() -> bool:
    hour = datetime.utcnow().hour
    return hour < 7 or hour >= 20


def record_file_activity(user_id: int, file_path: str, operation: str,
                         file_size: int = None) -> FileActivity:
    sensitive = is_sensitive(file_path)
    off_hours = is_off_hours()
    file_name = file_path.split('/')[-1].split('\\')[-1]

    activity = FileActivity(
        user_id=user_id,
        file_path=file_path,
        file_name=file_name,
        operation=operation,
        file_size=file_size,
        is_sensitive=sensitive,
        is_off_hours=off_hours,
    )
    db.session.add(activity)
    db.session.commit()

    # Trigger alert for sensitive operations outside business hours
    if sensitive and off_hours:
        _alert_sensitive_access(user_id, file_path, operation)

    return activity


def record_system_activity(user_id: int, activity_type: str, description: str,
                           resource: str = None, action: str = None,
                           result: str = 'success', source_ip: str = None) -> SystemActivity:
    off_hours = is_off_hours()
    activity = SystemActivity(
        user_id=user_id,
        activity_type=activity_type,
        description=description,
        source_ip=source_ip or _get_ip(),
        resource=resource,
        action=action,
        result=result,
    )
    db.session.add(activity)
    db.session.commit()
    return activity


def log_audit(user_id, action: str, target_type: str = None,
              target_id: int = None, details: str = None, ip: str = None):
    entry = AuditLog(
        user_id=user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=ip or _get_ip(),
    )
    db.session.add(entry)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()


def _get_ip() -> str:
    try:
        return flask_request.remote_addr or '127.0.0.1'
    except RuntimeError:
        return '127.0.0.1'


def _alert_sensitive_access(user_id: int, file_path: str, operation: str):
    from app.models.alert import SecurityAlert
    alert = SecurityAlert(
        user_id=user_id,
        alert_type='sensitive_file_access',
        severity='high',
        title='Sensitive File Access Outside Business Hours',
        description=(
            f'User accessed sensitive file "{file_path}" '
            f'with operation "{operation}" outside business hours.'
        ),
        status='open',
    )
    db.session.add(alert)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
