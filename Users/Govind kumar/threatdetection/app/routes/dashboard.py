from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import login_required, current_user
from sqlalchemy import func
from app.extensions import db
from app.models.user import User
from app.models.activity import LoginActivity, FileActivity, SystemActivity
from app.models.alert import SecurityAlert

dashboard_bp = Blueprint('dashboard', __name__)


def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Administrator access required.', 'danger')
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated


@dashboard_bp.route('/')
@login_required
def index():
    if current_user.is_admin:
        return redirect(url_for('dashboard.admin'))
    return redirect(url_for('dashboard.user_profile'))


@dashboard_bp.route('/dashboard')
@login_required
@_admin_required
def admin():
    cutoff_7d = datetime.utcnow() - timedelta(days=7)
    cutoff_30d = datetime.utcnow() - timedelta(days=30)

    # Summary stats
    total_users        = User.query.count()
    active_users       = User.query.filter_by(is_active=True).count()
    total_activities   = (LoginActivity.query.count() +
                          FileActivity.query.count() +
                          SystemActivity.query.count())
    open_alerts        = SecurityAlert.query.filter_by(status='open').count()
    critical_alerts    = SecurityAlert.query.filter_by(status='open', severity='critical').count()
    high_risk_users    = User.query.filter(User.risk_level.in_(['high', 'critical'])).count()
    suspicious_count   = (LoginActivity.query.filter_by(is_anomalous=True).count() +
                          FileActivity.query.filter_by(is_anomalous=True).count())

    # Recent alerts (last 10)
    recent_alerts = SecurityAlert.query.order_by(
        SecurityAlert.created_at.desc()
    ).limit(10).all()

    # Recent high-risk users
    high_risk = User.query.filter(
        User.risk_level.in_(['high', 'critical'])
    ).order_by(User.risk_score.desc()).limit(5).all()

    # Login trend (last 7 days) grouped by day
    login_trend = db.session.query(
        func.date(LoginActivity.login_time).label('day'),
        func.count(LoginActivity.id).label('total'),
        func.sum(func.IF(LoginActivity.status == 'failed', 1, 0)).label('failed'),
    ).filter(LoginActivity.login_time >= cutoff_7d).group_by(
        func.date(LoginActivity.login_time)
    ).order_by('day').all()

    login_labels  = [str(r.day) for r in login_trend]
    login_total   = [int(r.total) for r in login_trend]
    login_failed  = [int(r.failed or 0) for r in login_trend]

    # Risk distribution
    risk_dist = db.session.query(
        User.risk_level, func.count(User.id)
    ).group_by(User.risk_level).all()
    risk_dist_dict = {lvl: cnt for lvl, cnt in risk_dist}

    # Department risk
    dept_risk = db.session.query(
        User.department,
        func.avg(User.risk_score).label('avg_risk'),
    ).filter(User.department != None).group_by(User.department).all()

    # Alert severity breakdown (last 30 days)
    alert_severity = db.session.query(
        SecurityAlert.severity, func.count(SecurityAlert.id)
    ).filter(SecurityAlert.created_at >= cutoff_30d).group_by(
        SecurityAlert.severity
    ).all()
    alert_sev_dict = {sev: cnt for sev, cnt in alert_severity}

    return render_template('dashboard/admin.html',
        total_users=total_users,
        active_users=active_users,
        total_activities=total_activities,
        open_alerts=open_alerts,
        critical_alerts=critical_alerts,
        high_risk_users=high_risk_users,
        suspicious_count=suspicious_count,
        recent_alerts=recent_alerts,
        high_risk=high_risk,
        login_labels=login_labels,
        login_total=login_total,
        login_failed=login_failed,
        risk_dist=risk_dist_dict,
        dept_risk=dept_risk,
        alert_sev=alert_sev_dict,
    )


@dashboard_bp.route('/profile')
@login_required
def user_profile():
    cutoff = datetime.utcnow() - timedelta(days=7)
    user = current_user

    recent_logins = LoginActivity.query.filter_by(
        user_id=user.id
    ).order_by(LoginActivity.login_time.desc()).limit(10).all()

    recent_files = FileActivity.query.filter_by(
        user_id=user.id
    ).order_by(FileActivity.access_time.desc()).limit(10).all()

    alerts = SecurityAlert.query.filter_by(
        user_id=user.id, status='open'
    ).order_by(SecurityAlert.created_at.desc()).limit(5).all()

    # Login trend
    login_trend = db.session.query(
        func.date(LoginActivity.login_time).label('day'),
        func.count(LoginActivity.id).label('total'),
    ).filter(
        LoginActivity.user_id == user.id,
        LoginActivity.login_time >= cutoff,
    ).group_by(func.date(LoginActivity.login_time)).order_by('day').all()

    return render_template('dashboard/profile.html',
        user=user,
        recent_logins=recent_logins,
        recent_files=recent_files,
        alerts=alerts,
        login_trend=login_trend,
    )
