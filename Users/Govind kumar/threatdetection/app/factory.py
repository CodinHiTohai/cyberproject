import os
from flask import Flask
from config import config
from app.extensions import db, login_manager, bcrypt, csrf


def create_app(config_name=None):
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV', 'default')

    app = Flask(__name__, template_folder='templates', static_folder='static')
    app.config.from_object(config[config_name])

    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)

    # Ensure ML model directory exists
    os.makedirs(app.config['ML_MODEL_PATH'], exist_ok=True)

    # Register blueprints
    from app.routes.auth import auth_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.alerts import alerts_bp
    from app.routes.users import users_bp
    from app.routes.reports import reports_bp
    from app.routes.api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(api_bp)

    # Context processor — inject open alert count into every template
    @app.context_processor
    def inject_globals():
        from app.models.alert import SecurityAlert
        try:
            count = SecurityAlert.query.filter_by(status='open').count()
        except Exception:
            count = 0
        return {'open_alert_count': count}

    # Create database tables
    with app.app_context():
        db.create_all()
        _seed_admin(app)

    return app


def _seed_admin(app):
    """Create default admin user if not present."""
    from app.models.user import User
    from app.extensions import bcrypt as _bcrypt

    if User.query.filter_by(username='admin').first():
        return

    admin = User(
        username='admin',
        email='admin@threatdetection.local',
        full_name='System Administrator',
        department='IT Security',
        role='admin',
        is_active=True,
        risk_score=5.0,
        risk_level='low',
    )
    admin.password_hash = _bcrypt.generate_password_hash('Admin@1234').decode('utf-8')
    db.session.add(admin)

    # Sample regular users
    sample_users = [
        ('john.doe',   'john.doe@company.local',   'John Doe',    'Finance',     'user', 12.5, 'low'),
        ('jane.smith', 'jane.smith@company.local',  'Jane Smith',  'HR',          'user', 45.0, 'medium'),
        ('bob.wilson', 'bob.wilson@company.local',  'Bob Wilson',  'Engineering', 'user', 78.5, 'high'),
        ('alice.jones','alice.jones@company.local', 'Alice Jones', 'Sales',       'user', 25.0, 'low'),
        ('charlie.b',  'charlie.b@company.local',   'Charlie Brown','Legal',      'user', 92.0, 'critical'),
    ]
    pw = _bcrypt.generate_password_hash('User@1234').decode('utf-8')
    for uname, email, fname, dept, role, rs, rl in sample_users:
        u = User(username=uname, email=email, full_name=fname, department=dept,
                 role=role, is_active=True, risk_score=rs, risk_level=rl)
        u.password_hash = pw
        db.session.add(u)

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
