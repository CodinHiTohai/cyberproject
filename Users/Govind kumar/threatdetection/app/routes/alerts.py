from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify
from flask_login import login_required, current_user
from app.extensions import db
from app.models.alert import SecurityAlert
from app.models.user import User
from app.utils.monitor import log_audit

alerts_bp = Blueprint('alerts', __name__, url_prefix='/alerts')


def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Administrator access required.', 'danger')
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated


@alerts_bp.route('/')
@login_required
@_admin_required
def list_alerts():
    page     = request.args.get('page', 1, type=int)
    severity = request.args.get('severity', '')
    status   = request.args.get('status', '')
    per_page = 20

    query = SecurityAlert.query
    if severity:
        query = query.filter_by(severity=severity)
    if status:
        query = query.filter_by(status=status)

    alerts = query.order_by(SecurityAlert.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # Counts for sidebar
    counts = {
        'open':           SecurityAlert.query.filter_by(status='open').count(),
        'investigating':  SecurityAlert.query.filter_by(status='investigating').count(),
        'resolved':       SecurityAlert.query.filter_by(status='resolved').count(),
        'critical':       SecurityAlert.query.filter_by(severity='critical', status='open').count(),
        'high':           SecurityAlert.query.filter_by(severity='high',     status='open').count(),
    }

    return render_template('alerts/list.html', alerts=alerts, counts=counts,
                           severity_filter=severity, status_filter=status)


@alerts_bp.route('/<int:alert_id>')
@login_required
@_admin_required
def alert_detail(alert_id):
    alert = SecurityAlert.query.get_or_404(alert_id)
    user  = User.query.get(alert.user_id)
    return render_template('alerts/detail.html', alert=alert, user=user)


@alerts_bp.route('/<int:alert_id>/update', methods=['POST'])
@login_required
@_admin_required
def update_alert(alert_id):
    alert  = SecurityAlert.query.get_or_404(alert_id)
    action = request.form.get('action')
    note   = request.form.get('resolution_note', '')

    if action == 'investigate':
        alert.status = 'investigating'
        flash('Alert marked as under investigation.', 'info')
    elif action == 'resolve':
        alert.status        = 'resolved'
        alert.resolved_at   = datetime.utcnow()
        alert.resolved_by   = current_user.id
        alert.resolution_note = note
        flash('Alert resolved successfully.', 'success')
    elif action == 'false_positive':
        alert.status        = 'false_positive'
        alert.resolved_at   = datetime.utcnow()
        alert.resolved_by   = current_user.id
        alert.resolution_note = note
        flash('Alert marked as false positive.', 'warning')

    log_audit(current_user.id, f'ALERT_{action.upper()}', 'alert', alert_id,
              f'Alert status updated to {alert.status}', request.remote_addr)
    db.session.commit()
    return redirect(url_for('alerts.list_alerts'))


@alerts_bp.route('/create', methods=['POST'])
@login_required
@_admin_required
def create_alert():
    """Manual alert creation by admin."""
    user_id     = request.form.get('user_id', type=int)
    alert_type  = request.form.get('alert_type', 'manual')
    severity    = request.form.get('severity', 'medium')
    title       = request.form.get('title', '')
    description = request.form.get('description', '')

    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity=severity,
        title=title,
        description=description,
        status='open',
    )
    db.session.add(alert)
    db.session.commit()
    log_audit(current_user.id, 'ALERT_CREATED', 'alert', alert.id,
              f'Manual alert created for user {user_id}', request.remote_addr)
    flash('Alert created successfully.', 'success')
    return redirect(url_for('alerts.list_alerts'))
