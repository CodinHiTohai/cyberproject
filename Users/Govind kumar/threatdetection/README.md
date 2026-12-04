# ThreatGuard AI — Insider Threat Detection & Prevention System

> **B.Tech Final Year Project | AI & Cybersecurity**  
> *AI-Based Insider Threat Detection & Prevention using Isolation Forest Machine Learning*

---

## 📋 Project Overview

ThreatGuard AI is a full-stack cybersecurity application that monitors user activities within an organization and detects suspicious or abnormal behavior using Machine Learning. It provides a professional dark-themed dashboard, risk scoring, security alerts, and downloadable PDF reports.

**Technology Stack:** Python · Flask · MySQL · Scikit-learn · Isolation Forest · Bootstrap 5 · Chart.js

---

## 🗂️ Folder Structure

```
threatdetection/
├── app/
│   ├── __init__.py
│   ├── factory.py              # Flask app factory
│   ├── extensions.py           # Flask extensions (db, login, bcrypt, csrf)
│   ├── models/
│   │   ├── user.py             # User model
│   │   ├── activity.py         # Login/File/System activity models
│   │   └── alert.py            # SecurityAlert, RiskHistory, AuditLog
│   ├── routes/
│   │   ├── auth.py             # Login, logout, register
│   │   ├── dashboard.py        # Admin dashboard, user profile
│   │   ├── alerts.py           # Alert management
│   │   ├── users.py            # User management
│   │   ├── reports.py          # PDF report generation
│   │   └── api.py              # REST API (chart data, ML ops)
│   ├── ml/
│   │   ├── detector.py         # Isolation Forest anomaly detection
│   │   └── models/             # Saved model files (.joblib)
│   ├── utils/
│   │   ├── monitor.py          # Activity logging utilities
│   │   ├── risk.py             # Risk scoring engine
│   │   └── demo.py             # Synthetic demo data generator
│   ├── static/
│   │   ├── css/theme.css       # Dark cybersecurity theme
│   │   ├── js/app.js           # Frontend JavaScript
│   │   └── img/shield.svg      # App icon
│   └── templates/
│       ├── base.html           # Base layout (sidebar, topbar)
│       ├── auth/               # Login, register
│       ├── dashboard/          # Admin dashboard, user profile
│       ├── alerts/             # Alert list, detail
│       ├── users/              # User list, detail
│       └── reports/            # Reports page
├── data/
│   └── synthetic_training.csv  # ML training data (auto-generated)
├── tests/
│   └── test_app.py             # Pytest test suite (10 test classes)
├── docs/
│   └── architecture.md         # Architecture documentation
├── config.py                   # Application configuration
├── run.py                      # App entry point
├── train_model.py              # Standalone ML training script
├── schema.sql                  # MySQL database schema
├── requirements.txt            # Python dependencies
└── env.example                 # Environment variable template
```

---

## ⚙️ Installation & Setup

### Prerequisites

| Requirement       | Version     |
|-------------------|-------------|
| Python            | 3.10+       |
| MySQL Server      | 8.0+        |
| pip               | latest      |

### Step 1 — Clone & install dependencies

```bash
git clone https://github.com/your-repo/threatdetection.git
cd threatdetection
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/Mac
pip install -r requirements.txt
```

### Step 2 — Configure environment

```bash
copy env.example .env          # Windows
# cp env.example .env          # Linux/Mac
```

Edit `.env`:
```
SECRET_KEY=your-strong-secret-key
DATABASE_URL=mysql+pymysql://root:YOUR_PASSWORD@localhost/threatdetection
```

### Step 3 — Set up MySQL database

```sql
-- In MySQL shell:
CREATE DATABASE threatdetection CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

Or import the full schema:
```bash
mysql -u root -p < schema.sql
```

### Step 4 — Train the ML model (optional — auto-trains on first use)

```bash
python train_model.py
```

### Step 5 — Run the application

```bash
python run.py
```

Open **http://localhost:5000** in your browser.

---

## 🔐 Default Credentials

| Role  | Username     | Password    |
|-------|--------------|-------------|
| Admin | `admin`      | `Admin@1234` |
| User  | `john.doe`   | `User@1234`  |
| User  | `jane.smith` | `User@1234`  |
| User  | `bob.wilson` | `User@1234`  |

> ⚠️ **Change all passwords immediately in a production environment.**

---

## 🚀 Core Features

### 1. User Activity Monitoring
- Tracks login/logout events with timestamps and IP addresses
- Records session durations and off-hours activity
- Monitors file access, modifications, deletions

### 2. AI-Based Anomaly Detection (Isolation Forest)
- Builds 13-feature behavior vectors per user
- Trained on synthetic data (auto-generated if DB is sparse)
- Scores every user and flags anomalous behavior
- Accessible via dashboard: **Train AI Model → Run Detection**

### 3. Risk Scoring System
| Score | Level    | Color  |
|-------|----------|--------|
| 0–25  | Low      | Green  |
| 26–50 | Medium   | Yellow |
| 51–75 | High     | Orange |
| 76–100| Critical | Red    |

Contributing factors: failed logins, off-hours access, sensitive file ops, ML anomaly score, delete operations.

### 4. Security Alert System
- Auto-generates alerts for brute force, sensitive file access, off-hours activity
- Admin can investigate, resolve, or mark as false positive
- Severity levels: Low / Medium / High / Critical

### 5. Admin Dashboard
- KPI cards: Total users, Open alerts, High-risk users, Total events
- Charts: Login trend (7 days), Risk distribution (doughnut), Department risk (bar)
- Real-time clock and system status indicator

### 6. PDF Reports
- **Summary report**: All users, risk scores, open alerts
- **Per-user report**: Login history, file access, 30-day activity

---

## 🧪 Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

Expected: **10 test classes, 30+ test cases**

---

## 🌐 API Reference

| Endpoint                          | Method | Description                        |
|-----------------------------------|--------|------------------------------------|
| `/api/v1/stats/overview`          | GET    | System-wide statistics             |
| `/api/v1/stats/login-trend`       | GET    | Login trend (last N days)          |
| `/api/v1/stats/risk-distribution` | GET    | Risk level distribution            |
| `/api/v1/stats/alert-trend`       | GET    | Alert trend by severity            |
| `/api/v1/users/<id>/risk-history` | GET    | Per-user risk score history        |
| `/api/v1/ml/train`                | POST   | Train the Isolation Forest model   |
| `/api/v1/ml/predict-all`          | POST   | Run detection for all users        |
| `/api/v1/ml/predict/<id>`         | GET    | Predict anomaly for single user    |
| `/api/v1/simulate/data`           | POST   | Generate synthetic demo data       |

---

## 📊 ML Model Details

**Algorithm:** Isolation Forest (sklearn.ensemble.IsolationForest)  
**Contamination:** 9% (adjustable)  
**Estimators:** 200 trees  
**Features:** 13 behavioral features (login patterns, file access, system events)

The model is automatically retrained when insufficient real data is available. Training data is generated synthetically and labeled. No real attack traffic is generated or simulated.

---

## 🏗️ System Architecture

```
Browser ──► Flask App (run.py)
                │
      ┌─────────┼──────────────┐
      │         │              │
  Auth      Dashboard      API (REST)
  Routes     Routes         Routes
      │         │              │
      └────┬────┘              │
           │                   │
      SQLAlchemy ORM           │
           │                   │
        MySQL DB ◄─────────────┘
           │
    ┌──────┴───────┐
    │              │
  Models       ML Engine
  (User,        (IsolationForest
  Activity,      + StandardScaler)
  Alert)         ↓
              Risk Scorer
                  ↓
            Alert Generator
```

---

## 📝 Notes

- All demo data is **synthetically generated** for testing purposes
- No real system events are modified or exploited
- Sensitive file paths used in demo data are **fictitious examples**
- The system is designed for demonstration in a controlled lab environment
- For production use: change SECRET_KEY, disable DEBUG, enforce HTTPS

---

## 👨‍💻 Project Information

| Item            | Detail                                           |
|-----------------|--------------------------------------------------|
| Project Name    | AI-Based Insider Threat Detection & Prevention  |
| Technology      | Python, Flask, MySQL, Scikit-learn, Bootstrap 5  |
| ML Algorithm    | Isolation Forest                                 |
| Project Type    | B.Tech Final Year Project                        |
| Academic Year   | 2024–2025                                        |

---

*Built with IBM Bob — AI-Assisted Development*
