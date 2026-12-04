## IBM Cloud Deployment Guide

### Prerequisites
- IBM Cloud account (cloud.ibm.com)
- IBM Cloud CLI installed (`ibmcloud` command)
- Cloud Foundry CLI plugin

### Step 1 — Install IBM Cloud CLI

```bash
# Download from: https://cloud.ibm.com/docs/cli
ibmcloud login
ibmcloud target --cf
```

### Step 2 — Create MySQL Service on IBM Cloud

```bash
# Create a MySQL/ClearDB database instance
ibmcloud cf create-service cleardb spark threatguard-mysql
```

### Step 3 — Set Environment Variables

In IBM Cloud dashboard → Your App → Runtime → Environment Variables:

```
SECRET_KEY     = <generate-strong-random-key>
DATABASE_URL   = <from-threatguard-mysql-service-credentials>
FLASK_ENV      = production
```

### Step 4 — Deploy

```bash
# From the project root:
ibmcloud cf push threatguard-ai
```

Or using the manifest.yml:
```bash
ibmcloud cf push -f manifest.yml
```

### Step 5 — Initialize Database

```bash
ibmcloud cf ssh threatguard-ai
# Inside the container:
python -c "from app.factory import create_app; from app.extensions import db; app=create_app(); app.app_context().push(); db.create_all()"
python train_model.py
```

### Step 6 — Verify Deployment

```bash
ibmcloud cf apps
ibmcloud cf logs threatguard-ai --recent
```

App will be available at: `https://threatguard-ai.mybluemix.net`

---

### Local Development (alternative)

```bash
# Run with Gunicorn (production-like):
gunicorn run:app --bind 0.0.0.0:5000 --workers 2

# Run with Flask dev server:
python run.py
```

### Notes
- The `manifest.yml` configures 512MB RAM and 1 instance (suitable for demo)
- `Procfile` is used by IBM Cloud Foundry buildpack automatically
- `runtime.txt` specifies Python 3.11
- All secrets must be set as environment variables — never hardcoded
