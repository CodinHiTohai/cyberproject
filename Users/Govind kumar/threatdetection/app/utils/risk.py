"""
Risk scoring engine — calculates per-user risk scores from multiple signals.

Risk Score (0-100):
  - Failed login contribution   : up to 20 pts
  - Off-hours logins            : up to 15 pts
  - High file access frequency  : up to 15 pts
  - Sensitive file access       : up to 20 pts
  - ML anomaly score            : up to 20 pts
  - Delete operations           : up to 10 pts

Risk Levels:
  - 0-25   → low
  - 26-50  → medium
  - 51-75  → high
  - 76-100 → critical
"""

import json
from datetime import datetime, timedelta
from app.extensions import db


def recalculate_risk(user_id: int) -> dict:
    """
    Compute and persist risk score for a user.
    Returns dict with score, level, and contributing factors.
    """
    from app.models.user import User
    from app.models.activity import LoginActivity, FileActivity
    from app.models.alert import RiskScoreHistory

    user = User.query.get(user_id)
    if not user:
        return {}

    cutoff = datetime.utcnow() - timedelta(days=7)
    factors = []
    score   = 0.0

    # ── 1. Failed logins ────────────────────────────────────────────────────
    total_logins  = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
    ).count()
    failed_logins = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
        LoginActivity.status == 'failed',
    ).count()

    if failed_logins >= 10:
        contrib = 20.0
    elif failed_logins >= 5:
        contrib = 12.0
    elif failed_logins >= 2:
        contrib = 6.0
    else:
        contrib = float(failed_logins) * 1.5

    if contrib > 0:
        score += contrib
        factors.append({
            'factor': 'failed_logins',
            'value':   failed_logins,
            'contribution': round(contrib, 1),
            'description': f'{failed_logins} failed login attempts in last 7 days',
        })

    # ── 2. Off-hours logins ─────────────────────────────────────────────────
    off_logins = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
        LoginActivity.is_off_hours == True,
    ).count()

    contrib = min(off_logins * 3.0, 15.0)
    if contrib > 0:
        score += contrib
        factors.append({
            'factor': 'off_hours_logins',
            'value':   off_logins,
            'contribution': round(contrib, 1),
            'description': f'{off_logins} logins outside business hours (07:00-20:00)',
        })

    # ── 3. High file access frequency ───────────────────────────────────────
    file_ops = FileActivity.query.filter(
        FileActivity.user_id == user_id,
        FileActivity.access_time >= cutoff,
    ).count()

    if file_ops > 200:
        contrib = 15.0
    elif file_ops > 100:
        contrib = 10.0
    elif file_ops > 50:
        contrib = 5.0
    else:
        contrib = 0.0

    if contrib > 0:
        score += contrib
        factors.append({
            'factor': 'high_file_access',
            'value':   file_ops,
            'contribution': round(contrib, 1),
            'description': f'{file_ops} file operations — unusually high frequency',
        })

    # ── 4. Sensitive file access ────────────────────────────────────────────
    sensitive_ops = FileActivity.query.filter(
        FileActivity.user_id == user_id,
        FileActivity.access_time >= cutoff,
        FileActivity.is_sensitive == True,
    ).count()

    contrib = min(sensitive_ops * 4.0, 20.0)
    if contrib > 0:
        score += contrib
        factors.append({
            'factor': 'sensitive_file_access',
            'value':   sensitive_ops,
            'contribution': round(contrib, 1),
            'description': f'{sensitive_ops} accesses to sensitive/confidential files',
        })

    # ── 5. ML anomaly score ─────────────────────────────────────────────────
    try:
        from app.ml.detector import predict_anomaly
        result    = predict_anomaly(user_id)
        ml_score  = result.get('anomaly_score', 0)
        is_anm    = result.get('is_anomalous', False)
        # Isolation Forest: more negative = more anomalous
        # Map [-0.5, 0.0] to [20, 0] contribution
        if is_anm:
            contrib = min((-ml_score) * 40.0, 20.0)
        else:
            contrib = max(0.0, (-ml_score) * 10.0)

        if contrib > 0:
            score += contrib
            factors.append({
                'factor': 'ml_anomaly',
                'value':   round(ml_score, 4),
                'contribution': round(contrib, 1),
                'description': f'ML Isolation Forest anomaly score: {ml_score:.4f} ({"anomalous" if is_anm else "borderline"})',
            })
    except Exception:
        pass  # ML not yet trained — skip

    # ── 6. Delete operations ────────────────────────────────────────────────
    delete_ops = FileActivity.query.filter(
        FileActivity.user_id == user_id,
        FileActivity.access_time >= cutoff,
        FileActivity.operation == 'delete',
    ).count()

    contrib = min(delete_ops * 2.0, 10.0)
    if contrib > 0:
        score += contrib
        factors.append({
            'factor': 'delete_operations',
            'value':   delete_ops,
            'contribution': round(contrib, 1),
            'description': f'{delete_ops} file deletion operations',
        })

    # ── Clamp and categorize ─────────────────────────────────────────────────
    score = min(round(score, 2), 100.0)
    level = _score_to_level(score)

    # Persist
    user.risk_score = score
    user.risk_level = level
    user.updated_at = datetime.utcnow()

    history = RiskScoreHistory(
        user_id=user_id,
        risk_score=score,
        risk_level=level,
        contributing_factors=json.dumps(factors),
    )
    db.session.add(history)

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()

    return {
        'user_id':    user_id,
        'score':      score,
        'level':      level,
        'factors':    factors,
    }


def _score_to_level(score: float) -> str:
    if score >= 76:
        return 'critical'
    if score >= 51:
        return 'high'
    if score >= 26:
        return 'medium'
    return 'low'


def recalculate_all_risks():
    """Recalculate risk scores for every user (run by scheduler or admin)."""
    from app.models.user import User
    users = User.query.all()
    return [recalculate_risk(u.id) for u in users]
