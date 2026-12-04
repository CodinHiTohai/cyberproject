"""REST API endpoints for AJAX chart data and ML operations."""
import json
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request
from flask_login import login_required, current_user
from sqlalchemy import func
from app.extensions import db
from app.models.user import User
from app.models.activity import LoginActivity, FileActivity, SystemActivity
from app.models.alert import SecurityAlert

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')


def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            return jsonify({'error': 'Administrator access required'}), 403
        return f(*args, **kwargs)
    return decorated


@api_bp.route('/stats/overview')
@login_required
@_admin_required
def stats_overview():
    return jsonify({
        'total_users':     User.query.count(),
        'active_users':    User.query.filter_by(is_active=True).count(),
        'locked_users':    User.query.filter_by(is_locked=True).count(),
        'open_alerts':     SecurityAlert.query.filter_by(status='open').count(),
        'critical_users':  User.query.filter_by(risk_level='critical').count(),
        'high_risk_users': User.query.filter(User.risk_level.in_(['high', 'critical'])).count(),
        'total_logins':    LoginActivity.query.count(),
        'failed_logins':   LoginActivity.query.filter_by(status='failed').count(),
        'total_file_ops':  FileActivity.query.count(),
        'anomalous_events': (
            LoginActivity.query.filter_by(is_anomalous=True).count() +
            FileActivity.query.filter_by(is_anomalous=True).count()
        ),
    })


@api_bp.route('/stats/login-trend')
@login_required
@_admin_required
def login_trend():
    days   = request.args.get('days', 7, type=int)
    cutoff = datetime.utcnow() - timedelta(days=days)
    rows   = db.session.query(
        func.date(LoginActivity.login_time).label('day'),
        func.count(LoginActivity.id).label('total'),
        func.sum(func.IF(LoginActivity.status == 'failed', 1, 0)).label('failed'),
    ).filter(LoginActivity.login_time >= cutoff).group_by(
        func.date(LoginActivity.login_time)
    ).order_by('day').all()

    return jsonify({
        'labels':  [str(r.day) for r in rows],
        'total':   [int(r.total) for r in rows],
        'failed':  [int(r.failed or 0) for r in rows],
    })


@api_bp.route('/stats/risk-distribution')
@login_required
@_admin_required
def risk_distribution():
    rows = db.session.query(
        User.risk_level, func.count(User.id)
    ).group_by(User.risk_level).all()
    dist = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
    for lvl, cnt in rows:
        dist[lvl] = cnt
    return jsonify(dist)


@api_bp.route('/stats/alert-trend')
@login_required
@_admin_required
def alert_trend():
    days   = request.args.get('days', 14, type=int)
    cutoff = datetime.utcnow() - timedelta(days=days)
    rows   = db.session.query(
        func.date(SecurityAlert.created_at).label('day'),
        SecurityAlert.severity,
        func.count(SecurityAlert.id).label('count'),
    ).filter(SecurityAlert.created_at >= cutoff).group_by(
        func.date(SecurityAlert.created_at),
        SecurityAlert.severity,
    ).order_by('day').all()

    days_set = sorted({str(r.day) for r in rows})
    data     = {sev: [0] * len(days_set) for sev in ('low', 'medium', 'high', 'critical')}
    for r in rows:
        idx = days_set.index(str(r.day))
        data[r.severity][idx] = int(r.count)

    return jsonify({'labels': days_set, 'series': data})


@api_bp.route('/users/<int:user_id>/risk-history')
@login_required
@_admin_required
def user_risk_history(user_id):
    from app.models.alert import RiskScoreHistory
    rows = RiskScoreHistory.query.filter_by(user_id=user_id).order_by(
        RiskScoreHistory.calculated_at.asc()
    ).limit(30).all()
    return jsonify({
        'labels': [r.calculated_at.strftime('%m/%d %H:%M') for r in rows],
        'scores': [r.risk_score for r in rows],
        'levels': [r.risk_level for r in rows],
    })


@api_bp.route('/ml/train', methods=['POST'])
@login_required
@_admin_required
def train_ml():
    try:
        from app.ml.detector import train_model
        result = train_model()
        return jsonify({'status': 'success', 'metadata': result})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@api_bp.route('/ml/predict-all', methods=['POST'])
@login_required
@_admin_required
def predict_all():
    try:
        from app.ml.detector import predict_all_users
        results = predict_all_users()
        anomalous = sum(1 for r in results if r['is_anomalous'])
        return jsonify({
            'status':    'success',
            'total':     len(results),
            'anomalous': anomalous,
            'results':   results,
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@api_bp.route('/ml/predict/<int:user_id>')
@login_required
@_admin_required
def predict_user(user_id):
    try:
        from app.ml.detector import predict_anomaly
        result = predict_anomaly(user_id)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/simulate/data', methods=['POST'])
@login_required
@_admin_required
def simulate_data():
    """
    Simulate realistic user activity for demonstration.
    NOTE: This generates synthetic data for testing only — not real attack data.
    """
    try:
        from app.utils.demo import generate_demo_data
        summary = generate_demo_data()
        return jsonify({'status': 'success', 'summary': summary})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500
