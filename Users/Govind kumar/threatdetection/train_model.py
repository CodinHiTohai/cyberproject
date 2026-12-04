"""
Standalone ML training script.
Generates a synthetic dataset and trains the Isolation Forest model.
Run with:  python train_model.py
"""
import os
import sys
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report
from datetime import datetime

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FEATURE_NAMES = [
    'total_logins', 'failed_logins', 'failed_login_ratio',
    'off_hours_logins', 'unique_ips', 'avg_session_duration',
    'total_file_ops', 'sensitive_file_ops', 'delete_ops', 'off_hours_file_ops',
    'total_sys_events', 'failed_sys_events', 'unique_resources',
]

MODEL_DIR   = os.path.join('app', 'ml', 'models')
MODEL_FILE  = os.path.join(MODEL_DIR, 'isolation_forest.joblib')
SCALER_FILE = os.path.join(MODEL_DIR, 'scaler.joblib')
DATA_FILE   = os.path.join('data', 'synthetic_training.csv')

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs('data', exist_ok=True)


def generate_dataset(n_normal: int = 500, n_anomalous: int = 50,
                     seed: int = 42) -> pd.DataFrame:
    """
    Generate realistic synthetic user behavior data.
    Normal users represent typical employees.
    Anomalous users represent potential insider threats.
    NOTE: This is entirely synthetic for training/testing purposes.
    """
    rng = np.random.default_rng(seed)
    rows = []

    print(f"[+] Generating {n_normal} normal + {n_anomalous} anomalous samples...")

    # Normal behavior profiles
    profiles_normal = [
        # (description, login_range, fail_range, off_hrs, ip_range, session_range, file_range, sens_range, del_range)
        ("Regular Employee",  (1, 5),  (0, 1), (0, 1), (1, 2), (3600, 28800), (5, 30), (0, 2),  (0, 1)),
        ("IT Staff",          (3, 8),  (0, 2), (0, 2), (1, 3), (1800, 36000), (10, 60),(0, 5),  (0, 3)),
        ("Finance Analyst",   (2, 6),  (0, 1), (0, 1), (1, 2), (5400, 32400), (20, 50),(1, 5),  (0, 2)),
        ("Remote Worker",     (1, 4),  (0, 1), (1, 3), (2, 4), (3600, 25200), (5, 25), (0, 2),  (0, 1)),
    ]

    for _ in range(n_normal):
        _, lr, fr, oh, ip, sr, tfr, sfr, dr = profiles_normal[rng.integers(len(profiles_normal))]
        tl  = rng.integers(*lr)
        fl  = min(rng.integers(*fr), tl)
        rows.append({
            'total_logins':         tl,
            'failed_logins':        fl,
            'failed_login_ratio':   fl / tl if tl > 0 else 0,
            'off_hours_logins':     rng.integers(*oh),
            'unique_ips':           rng.integers(*ip),
            'avg_session_duration': float(rng.integers(*sr)),
            'total_file_ops':       rng.integers(*tfr),
            'sensitive_file_ops':   rng.integers(*sfr),
            'delete_ops':           rng.integers(*dr),
            'off_hours_file_ops':   rng.integers(0, 2),
            'total_sys_events':     rng.integers(2, 20),
            'failed_sys_events':    rng.integers(0, 2),
            'unique_resources':     rng.integers(1, 10),
            'label': 0,  # normal
        })

    # Anomalous behavior profiles
    profiles_anomalous = [
        ("Brute Force Attacker",    (30, 80), (20, 60), (5, 20), (8, 20), (60, 300),   (5, 20),   (0, 3),   (0, 2)),
        ("Data Exfiltrator",        (5, 15),  (0, 2),   (5, 15), (3, 8),  (600, 1800), (200, 500),(50, 150),(30, 100)),
        ("Privileged Abuser",       (10, 25), (3, 10),  (8, 20), (5, 12), (300, 1200), (100, 300),(30, 80), (20, 60)),
        ("After-Hours Infiltrator", (10, 30), (5, 15),  (10, 25),(10, 20),(120, 600),  (80, 200), (20, 60), (10, 30)),
    ]

    for _ in range(n_anomalous):
        _, lr, fr, oh, ip, sr, tfr, sfr, dr = profiles_anomalous[rng.integers(len(profiles_anomalous))]
        tl  = rng.integers(*lr)
        fl  = min(rng.integers(*fr), tl)
        rows.append({
            'total_logins':         tl,
            'failed_logins':        fl,
            'failed_login_ratio':   fl / tl if tl > 0 else 0,
            'off_hours_logins':     rng.integers(*oh),
            'unique_ips':           rng.integers(*ip),
            'avg_session_duration': float(rng.integers(*sr)),
            'total_file_ops':       rng.integers(*tfr),
            'sensitive_file_ops':   rng.integers(*sfr),
            'delete_ops':           rng.integers(*dr),
            'off_hours_file_ops':   rng.integers(5, 30),
            'total_sys_events':     rng.integers(50, 200),
            'failed_sys_events':    rng.integers(10, 50),
            'unique_resources':     rng.integers(15, 60),
            'label': 1,  # anomalous
        })

    df = pd.DataFrame(rows)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    return df


def train(df: pd.DataFrame, contamination: float = 0.09) -> dict:
    X     = df[FEATURE_NAMES].values
    y_true = df['label'].values  # only for evaluation

    scaler   = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        max_samples='auto',
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_scaled)

    # Evaluate (Isolation Forest labels: -1=anomalous, 1=normal)
    preds  = model.predict(X_scaled)
    y_pred = (preds == -1).astype(int)

    scores = model.score_samples(X_scaled)

    joblib.dump(model,  MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)

    return {
        'n_samples':     len(X),
        'n_normal':      int((y_true == 0).sum()),
        'n_anomalous':   int((y_true == 1).sum()),
        'contamination': contamination,
        'mean_score':    float(np.mean(scores)),
        'min_score':     float(np.min(scores)),
        'max_score':     float(np.max(scores)),
    }


if __name__ == '__main__':
    print("=" * 55)
    print("  ThreatGuard AI - Isolation Forest Training Script")
    print("=" * 55)

    df = generate_dataset(n_normal=500, n_anomalous=50)
    df.to_csv(DATA_FILE, index=False)
    print(f"[+] Dataset saved to {DATA_FILE} ({len(df)} rows)")

    print("[+] Training Isolation Forest model...")
    result = train(df)

    print("\n[OK] Training complete!")
    print(f"    Samples  : {result['n_samples']} ({result['n_normal']} normal, {result['n_anomalous']} anomalous)")
    print(f"    Contamination: {result['contamination']}")
    print(f"    Score range  : [{result['min_score']:.4f}, {result['max_score']:.4f}]")
    print(f"    Mean score   : {result['mean_score']:.4f}")
    print(f"\n[OK] Model saved to {MODEL_FILE}")
    print(f"[OK] Scaler saved to {SCALER_FILE}")
    print("=" * 55)
