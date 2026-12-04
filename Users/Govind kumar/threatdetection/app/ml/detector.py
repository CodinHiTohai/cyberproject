"""
Isolation Forest-based anomaly detector for insider threat detection.

Feature vector per user (computed over a rolling 7-day window):
  0  total_logins          – total login events
  1  failed_logins         – count of failed logins
  2  failed_login_ratio    – failed / total (0 if total == 0)
  3  off_hours_logins      – logins outside 07:00-20:00
  4  unique_ips            – distinct source IP addresses
  5  avg_session_duration  – mean session length in seconds
  6  total_file_ops        – total file operations
  7  sensitive_file_ops    – operations on sensitive files
  8  delete_ops            – file delete operations
  9  off_hours_file_ops    – file ops outside business hours
  10 total_sys_events      – total system activity events
  11 failed_sys_events     – failed/blocked system events
  12 unique_resources      – distinct resources accessed
"""

import os
import joblib
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

MODEL_DIR   = os.path.join(os.path.dirname(__file__), 'models')
MODEL_FILE  = os.path.join(MODEL_DIR, 'isolation_forest.joblib')
SCALER_FILE = os.path.join(MODEL_DIR, 'scaler.joblib')

os.makedirs(MODEL_DIR, exist_ok=True)

FEATURE_NAMES = [
    'total_logins', 'failed_logins', 'failed_login_ratio',
    'off_hours_logins', 'unique_ips', 'avg_session_duration',
    'total_file_ops', 'sensitive_file_ops', 'delete_ops', 'off_hours_file_ops',
    'total_sys_events', 'failed_sys_events', 'unique_resources',
]


def _load_model():
    if os.path.exists(MODEL_FILE) and os.path.exists(SCALER_FILE):
        return joblib.load(MODEL_FILE), joblib.load(SCALER_FILE)
    return None, None


def _save_model(model, scaler):
    joblib.dump(model, MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)


def build_feature_vector(user_id: int, days: int = 7) -> np.ndarray:
    """Extract feature vector for a single user over `days` days."""
    from app.models.activity import LoginActivity, FileActivity, SystemActivity
    cutoff = datetime.utcnow() - timedelta(days=days)

    # Login features
    logins = LoginActivity.query.filter(
        LoginActivity.user_id == user_id,
        LoginActivity.login_time >= cutoff,
    ).all()

    total_logins         = len(logins)
    failed_logins        = sum(1 for l in logins if l.status == 'failed')
    off_hours_logins     = sum(1 for l in logins if l.is_off_hours)
    unique_ips           = len({l.ip_address for l in logins if l.ip_address})
    failed_login_ratio   = failed_logins / total_logins if total_logins else 0.0
    durations            = [l.session_duration for l in logins if l.session_duration]
    avg_session_duration = float(np.mean(durations)) if durations else 0.0

    # File activity features
    files = FileActivity.query.filter(
        FileActivity.user_id == user_id,
        FileActivity.access_time >= cutoff,
    ).all()

    total_file_ops       = len(files)
    sensitive_file_ops   = sum(1 for f in files if f.is_sensitive)
    delete_ops           = sum(1 for f in files if f.operation == 'delete')
    off_hours_file_ops   = sum(1 for f in files if f.is_off_hours)

    # System activity features
    sys_events = SystemActivity.query.filter(
        SystemActivity.user_id == user_id,
        SystemActivity.activity_time >= cutoff,
    ).all()

    total_sys_events     = len(sys_events)
    failed_sys_events    = sum(1 for s in sys_events if s.result in ('failure', 'blocked'))
    unique_resources     = len({s.resource for s in sys_events if s.resource})

    return np.array([[
        total_logins, failed_logins, failed_login_ratio,
        off_hours_logins, unique_ips, avg_session_duration,
        total_file_ops, sensitive_file_ops, delete_ops, off_hours_file_ops,
        total_sys_events, failed_sys_events, unique_resources,
    ]], dtype=float)


def build_dataset_from_db(days: int = 30) -> pd.DataFrame:
    """Build a feature matrix for ALL users from the database."""
    from app.models.user import User
    users = User.query.all()
    rows = []
    for user in users:
        vec = build_feature_vector(user.id, days=days)
        row = {name: vec[0][i] for i, name in enumerate(FEATURE_NAMES)}
        row['user_id'] = user.id
        rows.append(row)
    return pd.DataFrame(rows)


def train_model(contamination: float = 0.1, n_estimators: int = 100,
                random_state: int = 42) -> dict:
    """
    Train the Isolation Forest on data from the database.
    Returns a dict with training metadata.
    """
    df = build_dataset_from_db(days=30)
    if len(df) < 5:
        # Not enough real data — load synthetic training data
        df = _load_synthetic_data()

    X = df[FEATURE_NAMES].values
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(X_scaled)
    _save_model(model, scaler)

    scores = model.score_samples(X_scaled)
    return {
        'n_samples':     len(X),
        'n_features':    len(FEATURE_NAMES),
        'contamination': contamination,
        'n_estimators':  n_estimators,
        'mean_score':    float(np.mean(scores)),
        'min_score':     float(np.min(scores)),
        'max_score':     float(np.max(scores)),
        'trained_at':    datetime.utcnow().isoformat(),
    }


def predict_anomaly(user_id: int) -> dict:
    """
    Predict anomaly score for a single user.
    Returns dict with score, is_anomalous, and feature breakdown.
    """
    model, scaler = _load_model()
    if model is None:
        # Auto-train if no model exists
        train_model()
        model, scaler = _load_model()

    vec   = build_feature_vector(user_id)
    X_sc  = scaler.transform(vec)
    score = float(model.score_samples(X_sc)[0])
    pred  = int(model.predict(X_sc)[0])   # -1 anomalous, 1 normal

    is_anomalous = pred == -1

    # Identify top contributing features (highest magnitude z-scores)
    z_scores   = np.abs(X_sc[0])
    top_idx    = np.argsort(z_scores)[::-1][:3]
    top_feats  = [
        {'feature': FEATURE_NAMES[i], 'value': float(vec[0][i]), 'z': float(z_scores[i])}
        for i in top_idx
    ]

    return {
        'user_id':       user_id,
        'anomaly_score': round(score, 4),
        'is_anomalous':  is_anomalous,
        'prediction':    pred,
        'top_features':  top_feats,
        'computed_at':   datetime.utcnow().isoformat(),
    }


def predict_all_users() -> list:
    """Run anomaly detection for all users and persist scores."""
    from app.models.user import User
    from app.extensions import db
    from app.models.activity import LoginActivity, FileActivity

    model, scaler = _load_model()
    if model is None:
        train_model()
        model, scaler = _load_model()

    df = build_dataset_from_db(days=7)
    if df.empty:
        return []

    X      = df[FEATURE_NAMES].values
    X_sc   = scaler.transform(X)
    scores = model.score_samples(X_sc)
    preds  = model.predict(X_sc)

    results = []
    for i, row in df.iterrows():
        uid   = int(row['user_id'])
        score = float(scores[i])
        pred  = int(preds[i])
        is_an = pred == -1

        # Persist anomaly score to recent activities
        _persist_anomaly(uid, score, is_an)
        results.append({'user_id': uid, 'score': score, 'is_anomalous': is_an})

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()

    return results


def _persist_anomaly(user_id: int, score: float, is_anomalous: bool):
    from app.models.activity import LoginActivity, FileActivity, SystemActivity
    from app.extensions import db

    for Model in (LoginActivity, FileActivity, SystemActivity):
        last = Model.query.filter_by(user_id=user_id).order_by(
            Model.id.desc()
        ).first()
        if last:
            last.anomaly_score = score
            last.is_anomalous  = is_anomalous


def _load_synthetic_data() -> pd.DataFrame:
    """Load synthetic training data from CSV, or generate it if missing."""
    csv_path = os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'synthetic_training.csv')
    csv_path = os.path.normpath(csv_path)
    if os.path.exists(csv_path):
        return pd.read_csv(csv_path)
    return _generate_synthetic_data()


def _generate_synthetic_data(n_normal: int = 200, n_anomalous: int = 20) -> pd.DataFrame:
    """Generate synthetic normal and anomalous user behavior."""
    rng = np.random.default_rng(42)
    rows = []

    # Normal behavior
    for _ in range(n_normal):
        rows.append({
            'total_logins':          rng.integers(1, 10),
            'failed_logins':         rng.integers(0, 2),
            'failed_login_ratio':    rng.uniform(0, 0.1),
            'off_hours_logins':      rng.integers(0, 1),
            'unique_ips':            rng.integers(1, 3),
            'avg_session_duration':  rng.integers(1800, 28800),
            'total_file_ops':        rng.integers(5, 50),
            'sensitive_file_ops':    rng.integers(0, 3),
            'delete_ops':            rng.integers(0, 2),
            'off_hours_file_ops':    rng.integers(0, 2),
            'total_sys_events':      rng.integers(5, 30),
            'failed_sys_events':     rng.integers(0, 2),
            'unique_resources':      rng.integers(1, 10),
        })

    # Anomalous behavior
    for _ in range(n_anomalous):
        rows.append({
            'total_logins':          rng.integers(20, 60),
            'failed_logins':         rng.integers(10, 40),
            'failed_login_ratio':    rng.uniform(0.5, 1.0),
            'off_hours_logins':      rng.integers(5, 20),
            'unique_ips':            rng.integers(5, 20),
            'avg_session_duration':  rng.integers(60, 300),
            'total_file_ops':        rng.integers(100, 500),
            'sensitive_file_ops':    rng.integers(20, 100),
            'delete_ops':            rng.integers(10, 50),
            'off_hours_file_ops':    rng.integers(10, 40),
            'total_sys_events':      rng.integers(100, 400),
            'failed_sys_events':     rng.integers(20, 80),
            'unique_resources':      rng.integers(20, 80),
        })

    return pd.DataFrame(rows)
