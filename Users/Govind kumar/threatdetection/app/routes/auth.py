from datetime import datetime
from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions import db, bcrypt
from app.models.user import User
from app.models.activity import LoginActivity
from app.utils.monitor import log_audit
from app.utils.risk import recalculate_risk

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

FAILED_LOGIN_THRESHOLD = 5


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        remember = bool(request.form.get('remember'))
        ip       = request.remote_addr
        ua       = request.user_agent.string[:255]

        user = User.query.filter_by(username=username).first()

        # Count recent failed logins
        recent_failures = 0
        if user:
            recent_failures = LoginActivity.query.filter_by(
                user_id=user.id, status='failed'
            ).filter(
                LoginActivity.login_time >= datetime.utcnow().replace(
                    hour=0, minute=0, second=0, microsecond=0)
            ).count()

        # Account locked check
        if user and user.is_locked:
            _record_login(user.id, ip, ua, 'locked', 'Account is locked')
            flash('Your account has been locked due to suspicious activity. Contact admin.', 'danger')
            return render_template('auth/login.html')

        # Validate credentials
        if user and bcrypt.check_password_hash(user.password_hash, password):
            hour = datetime.utcnow().hour
            is_off_hours = hour < 7 or hour >= 20

            activity = _record_login(user.id, ip, ua, 'success', is_off_hours=is_off_hours)
            session['login_activity_id'] = activity.id

            user.last_login = datetime.utcnow()
            db.session.commit()

            login_user(user, remember=remember)
            recalculate_risk(user.id)
            log_audit(user.id, 'USER_LOGIN', 'user', user.id, f'Login from {ip}', ip)

            next_page = request.args.get('next')
            flash(f'Welcome back, {user.full_name or user.username}!', 'success')
            return redirect(next_page or url_for('dashboard.index'))
        else:
            if user:
                _record_login(user.id, ip, ua, 'failed', 'Invalid password')
                # Lock account after threshold
                if recent_failures + 1 >= FAILED_LOGIN_THRESHOLD:
                    user.is_locked = True
                    db.session.commit()
                    _trigger_alert(user.id, 'brute_force',
                                   f'Account locked after {FAILED_LOGIN_THRESHOLD} failed login attempts')
                    flash('Account locked due to multiple failed attempts. Contact admin.', 'danger')
                else:
                    flash(f'Invalid credentials. {FAILED_LOGIN_THRESHOLD - recent_failures - 1} attempts remaining.', 'danger')
            else:
                flash('Invalid credentials.', 'danger')

    return render_template('auth/login.html')


@auth_bp.route('/logout')
@login_required
def logout():
    # Update session duration
    login_activity_id = session.pop('login_activity_id', None)
    if login_activity_id:
        activity = LoginActivity.query.get(login_activity_id)
        if activity:
            activity.logout_time = datetime.utcnow()
            if activity.login_time:
                delta = datetime.utcnow() - activity.login_time
                activity.session_duration = int(delta.total_seconds())
            db.session.commit()

    log_audit(current_user.id, 'USER_LOGOUT', 'user', current_user.id,
              f'Logout from {request.remote_addr}', request.remote_addr)
    username = current_user.username
    logout_user()
    flash(f'You have been logged out, {username}.', 'info')
    return redirect(url_for('auth.login'))


@auth_bp.route('/register', methods=['GET', 'POST'])
@login_required
def register():
    """Admin-only: register a new user."""
    if not current_user.is_admin:
        flash('Administrator access required.', 'danger')
        return redirect(url_for('dashboard.index'))

    if request.method == 'POST':
        username   = request.form.get('username', '').strip()
        email      = request.form.get('email', '').strip()
        password   = request.form.get('password', '')
        full_name  = request.form.get('full_name', '').strip()
        department = request.form.get('department', '').strip()
        role       = request.form.get('role', 'user')

        if User.query.filter_by(username=username).first():
            flash('Username already exists.', 'danger')
            return render_template('auth/register.html')

        if User.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            return render_template('auth/register.html')

        new_user = User(
            username=username, email=email,
            full_name=full_name, department=department,
            role=role, is_active=True, risk_score=0.0, risk_level='low',
        )
        new_user.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        db.session.add(new_user)
        db.session.commit()

        log_audit(current_user.id, 'USER_CREATED', 'user', new_user.id,
                  f'Created user {username}', request.remote_addr)
        flash(f'User {username} created successfully.', 'success')
        return redirect(url_for('users.list_users'))

    return render_template('auth/register.html')


# ── Helpers ────────────────────────────────────────────────────────────────

def _record_login(user_id, ip, ua, status, failure_reason=None, is_off_hours=False):
    hour = datetime.utcnow().hour
    off_hours = is_off_hours or hour < 7 or hour >= 20
    activity = LoginActivity(
        user_id=user_id,
        ip_address=ip,
        user_agent=ua,
        status=status,
        failure_reason=failure_reason,
        is_off_hours=off_hours,
    )
    db.session.add(activity)
    db.session.commit()
    return activity


def _trigger_alert(user_id, alert_type, description):
    from app.models.alert import SecurityAlert
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity='high',
        title='Brute Force Login Attempt Detected',
        description=description,
        status='open',
    )
    db.session.add(alert)
    db.session.commit()
