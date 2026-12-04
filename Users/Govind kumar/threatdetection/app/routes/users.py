from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from sqlalchemy import func
from app.extensions import db
from app.models.user import User
from app.models.activity import LoginActivity, FileActivity, SystemActivity
from app.models.alert import SecurityAlert, RiskScoreHistory
from app.utils.monitor import log_audit
from app.utils.risk import recalculate_risk

users_bp = Blueprint('users', __name__, url_prefix='/users')


def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Administrator access required.', 'danger')
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated


@users_bp.route('/')
@login_required
@_admin_required
def list_users():
    risk_filter  = request.args.get('risk', '')
    dept_filter  = request.args.get('dept', '')
    search       = request.args.get('search', '')
    page         = request.args.get('page', 1, type=int)

    query = User.query
    if risk_filter:
        query = query.filter_by(risk_level=risk_filter)
    if dept_filter:
        query = query.filter_by(department=dept_filter)
    if search:
        query = query.filter(
            User.username.ilike(f'%{search}%') |
            User.full_name.ilike(f'%{search}%') |
            User.email.ilike(f'%{search}%')
        )

    users = query.order_by(User.risk_score.desc()).paginate(
        page=page, per_page=20, error_out=False
    )
    departments = db.session.query(User.department).distinct().filter(User.department != None).all()
    departments = [d[0] for d in departments]

    return render_template('users/list.html', users=users,
                           departments=departments,
                           risk_filter=risk_filter,
                           dept_filter=dept_filter,
                           search=search)


@users_bp.route('/<int:user_id>')
@login_required
@_admin_required
def user_detail(user_id):
    user    = User.query.get_or_404(user_id)
    cutoff  = datetime.utcnow() - timedelta(days=30)

    # Activity summaries
    login_count  = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
    ).count()
    failed_count = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
        LoginActivity.status == 'failed',
    ).count()
    file_count   = FileActivity.query.filter(
        FileActivity.user_id == user_id,
        FileActivity.access_time >= cutoff,
    ).count()
    alert_count  = SecurityAlert.query.filter_by(user_id=user_id, status='open').count()

    # Recent activities
    recent_logins = LoginActivity.query.filter_by(user_id=user_id).order_by(
        LoginActivity.login_time.desc()
    ).limit(15).all()
    recent_files  = FileActivity.query.filter_by(user_id=user_id).order_by(
        FileActivity.access_time.desc()
    ).limit(15).all()
    recent_alerts = SecurityAlert.query.filter_by(user_id=user_id).order_by(
        SecurityAlert.created_at.desc()
    ).limit(10).all()

    # Risk history (last 14 data points)
    risk_history = RiskScoreHistory.query.filter_by(user_id=user_id).order_by(
        RiskScoreHistory.calculated_at.desc()
    ).limit(14).all()[::-1]

    # ML prediction
    ml_result = None
    try:
        from app.ml.detector import predict_anomaly
        ml_result = predict_anomaly(user_id)
    except Exception:
        pass

    return render_template('users/detail.html',
        user=user,
        login_count=login_count,
        failed_count=failed_count,
        file_count=file_count,
        alert_count=alert_count,
        recent_logins=recent_logins,
        recent_files=recent_files,
        recent_alerts=recent_alerts,
        risk_history=risk_history,
        ml_result=ml_result,
    )


@users_bp.route('/<int:user_id>/lock', methods=['POST'])
@login_required
@_admin_required
def lock_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_locked = True
    db.session.commit()
    log_audit(current_user.id, 'USER_LOCKED', 'user', user_id,
              f'User {user.username} locked by admin', request.remote_addr)
    flash(f'User {user.username} has been locked.', 'warning')
    return redirect(url_for('users.user_detail', user_id=user_id))


@users_bp.route('/<int:user_id>/unlock', methods=['POST'])
@login_required
@_admin_required
def unlock_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_locked = False
    db.session.commit()
    log_audit(current_user.id, 'USER_UNLOCKED', 'user', user_id,
              f'User {user.username} unlocked by admin', request.remote_addr)
    flash(f'User {user.username} has been unlocked.', 'success')
    return redirect(url_for('users.user_detail', user_id=user_id))


@users_bp.route('/<int:user_id>/recalculate-risk', methods=['POST'])
@login_required
@_admin_required
def recalculate_user_risk(user_id):
    result = recalculate_risk(user_id)
    flash(f'Risk score recalculated: {result.get("score", 0):.1f} ({result.get("level", "").upper()})', 'info')
    return redirect(url_for('users.user_detail', user_id=user_id))
