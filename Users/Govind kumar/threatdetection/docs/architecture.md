# ThreatGuard AI — System Architecture & Technical Documentation

## 1. Architecture Overview

ThreatGuard AI follows a **Model-View-Controller (MVC)** architectural pattern implemented with Flask blueprints.

```
┌─────────────────────────────────────────────────────────────┐
│                    Browser / Admin Client                    │
└───────────────────────────┬─────────────────────────────────┘
                            │  HTTP / HTTPS
┌───────────────────────────▼─────────────────────────────────┐
│              Flask Application (run.py)                      │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                  Blueprints                          │    │
│  │  auth │ dashboard │ users │ alerts │ reports │ api  │    │
│  └───────────────────────┬─────────────────────────────┘    │
│  ┌────────────┐  ┌───────▼──────┐  ┌──────────────────┐    │
│  │  ML Engine │  │  ORM Layer   │  │  Utils           │    │
│  │ Isolation  │  │ (SQLAlchemy) │  │ monitor.py       │    │
│  │  Forest    │  └───────┬──────┘  │ risk.py          │    │
│  │ detector.py│          │         │ demo.py          │    │
│  └────────────┘          │         └──────────────────┘    │
└──────────────────────────┼──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                   MySQL Database                             │
│  users │ login_activity │ file_activity │ system_activity  │
│  security_alerts │ risk_score_history │ audit_log          │
└─────────────────────────────────────────────────────────────┘
```

## 2. Database Entity Relationship

```
users (1) ──< login_activity
users (1) ──< file_activity
users (1) ──< system_activity
users (1) ──< security_alerts
users (1) ──< risk_score_history
users (1) ──< audit_log
security_alerts >── users (resolved_by FK)
```

## 3. ML Pipeline

```
Raw DB Data
    │
    ▼
build_feature_vector(user_id)
    │  13 features extracted from last 7 days:
    │  login counts, file ops, system events
    ▼
StandardScaler.transform()
    │
    ▼
IsolationForest.predict()   ──► -1 (anomalous) / 1 (normal)
IsolationForest.score_samples() ──► float anomaly score
    │
    ▼
Risk Scoring Engine
    │  Weighted combination of:
    │  - failed logins (up to 20 pts)
    │  - off-hours logins (up to 15 pts)
    │  - file access frequency (up to 15 pts)
    │  - sensitive file access (up to 20 pts)
    │  - ML anomaly score (up to 20 pts)
    │  - delete operations (up to 10 pts)
    ▼
risk_score (0-100) → risk_level (low/medium/high/critical)
    │
    ▼
Alert Generation (if threshold exceeded)
```

## 4. Security Considerations

| Feature                     | Implementation                              |
|-----------------------------|---------------------------------------------|
| Password hashing            | bcrypt (12 rounds)                          |
| Session management          | Flask-Login with HTTPOnly cookies           |
| CSRF protection             | Flask-WTF CSRFProtect on all POST forms     |
| Account lockout             | After 5 failed logins                       |
| SQL injection prevention    | SQLAlchemy ORM (parameterized queries)      |
| XSS prevention              | Jinja2 autoescaping                         |
| Sensitive data              | Password hash never exposed in to_dict()   |

## 5. Feature Vector Details

| Index | Feature                | Description                               |
|-------|------------------------|-------------------------------------------|
| 0     | total_logins           | Total login events (7-day window)         |
| 1     | failed_logins          | Count of failed login attempts            |
| 2     | failed_login_ratio     | failed / total (0 if no logins)           |
| 3     | off_hours_logins       | Logins outside 07:00–20:00                |
| 4     | unique_ips             | Distinct source IP addresses              |
| 5     | avg_session_duration   | Mean session length (seconds)             |
| 6     | total_file_ops         | Total file operations                     |
| 7     | sensitive_file_ops     | Operations on sensitive files             |
| 8     | delete_ops             | File deletion operations                  |
| 9     | off_hours_file_ops     | File ops outside business hours           |
| 10    | total_sys_events       | Total system activity events              |
| 11    | failed_sys_events      | Failed/blocked system events              |
| 12    | unique_resources       | Distinct resources accessed               |

## 6. Alert Types

| Alert Type              | Trigger Condition                                        |
|-------------------------|----------------------------------------------------------|
| `brute_force`           | ≥5 failed logins in one day                              |
| `off_hours_access`      | Login + activity outside 07:00–20:00                    |
| `sensitive_file_access` | Access to sensitive file outside business hours          |
| `data_exfiltration`     | High-volume file copy/move operations                    |
| `privilege_escalation`  | Blocked privilege escalation system event               |
| `manual`                | Manually created by administrator                       |

## 7. Deployment Notes

For production deployment:
1. Set `DEBUG=False` in config
2. Use a strong random `SECRET_KEY` (32+ bytes)
3. Enable HTTPS (`SESSION_COOKIE_SECURE = True`)
4. Use Gunicorn or uWSGI as the WSGI server
5. Place behind Nginx reverse proxy
6. Enable MySQL SSL connection
7. Regular model retraining (cron job: `python train_model.py`)
