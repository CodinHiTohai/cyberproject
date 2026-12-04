"""
Test suite — AI-Based Insider Threat Detection System
Run with:  python -m pytest tests/ -v
"""
import pytest
import os
import sys
import numpy as np

# ── Setup test app ─────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ['DATABASE_URL'] = 'sqlite:///:memory:'


@pytest.fixture(scope='module')
def app():
    from app.factory import create_app
    application = create_app('development')
    application.config['TESTING'] = True
    application.config['WTF_CSRF_ENABLED'] = False
    application.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    return application


@pytest.fixture(scope='module')
def db(app):
    from app.extensions import db as _db
    with app.app_context():
        _db.create_all()
        yield _db
        _db.drop_all()


@pytest.fixture()
def client(app):
    """Each test gets a fresh client with no session."""
    with app.test_client() as c:
        yield c


@pytest.fixture()
def ctx(app):
    with app.app_context():
        yield


# ══════════════════════════════════════════════════════════════════════════════
# 1. Configuration Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestConfig:
    def test_secret_key_set(self, app):
        assert app.config['SECRET_KEY'] != ''

    def test_database_uri_set(self, app):
        assert app.config['SQLALCHEMY_DATABASE_URI'] != ''

    def test_ml_model_path_exists(self, app):
        assert 'ML_MODEL_PATH' in app.config
        # Directory should be created on startup
        assert os.path.isdir(app.config['ML_MODEL_PATH'])


# ══════════════════════════════════════════════════════════════════════════════
# 2. Database Model Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestUserModel:
    def test_create_user(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.extensions import bcrypt
            u = User(
                username='testuser_01',
                email='testuser_01@test.local',
                full_name='Test User',
                department='QA',
                role='user',
                is_active=True,
                risk_score=0.0,
                risk_level='low',
            )
            u.password_hash = bcrypt.generate_password_hash('Test@1234').decode('utf-8')
            db.session.add(u)
            db.session.commit()
            found = User.query.filter_by(username='testuser_01').first()
            assert found is not None
            assert found.email == 'testuser_01@test.local'
            assert found.role == 'user'

    def test_password_hash_not_plaintext(self, app, db):
        with app.app_context():
            from app.models.user import User
            u = User.query.filter_by(username='testuser_01').first()
            if u:
                assert u.password_hash != 'Test@1234'
                assert len(u.password_hash) > 20

    def test_user_is_admin_property(self, app, db):
        with app.app_context():
            from app.models.user import User
            admin = User(
                username='admintest_02', email='admin2@test.local',
                full_name='Admin Test', department='IT', role='admin',
                is_active=True, risk_score=0.0, risk_level='low',
            )
            admin.password_hash = 'hashed'
            regular = User(
                username='usertest_02', email='user2@test.local',
                full_name='User Test', department='HR', role='user',
                is_active=True, risk_score=0.0, risk_level='low',
            )
            regular.password_hash = 'hashed'
            db.session.add_all([admin, regular])
            db.session.commit()
            assert admin.is_admin is True
            assert regular.is_admin is False

    def test_risk_badge_class(self, app, db):
        with app.app_context():
            from app.models.user import User
            u = User(
                username='risktest_03', email='risk3@test.local',
                full_name='Risk Test', role='user', is_active=True,
                risk_score=85.0, risk_level='critical',
            )
            u.password_hash = 'hashed'
            db.session.add(u)
            db.session.commit()
            assert u.risk_badge_class == 'badge-critical'

    def test_user_to_dict(self, app, db):
        with app.app_context():
            from app.models.user import User
            u = User.query.filter_by(username='testuser_01').first()
            if u:
                d = u.to_dict()
                assert 'id' in d
                assert 'username' in d
                assert 'risk_score' in d
                assert 'password_hash' not in d  # must never expose hash


# ══════════════════════════════════════════════════════════════════════════════
# 3. Activity Model Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestActivityModels:
    def test_create_login_activity(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.models.activity import LoginActivity
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip('testuser_01 not found')
            la = LoginActivity(
                user_id=u.id,
                ip_address='192.168.1.1',
                status='success',
                is_off_hours=False,
            )
            db.session.add(la)
            db.session.commit()
            found = LoginActivity.query.filter_by(user_id=u.id).first()
            assert found is not None
            assert found.status == 'success'

    def test_create_file_activity(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.models.activity import FileActivity
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip('testuser_01 not found')
            fa = FileActivity(
                user_id=u.id,
                file_path='/home/shared/confidential/secret.docx',
                file_name='secret.docx',
                operation='read',
                is_sensitive=True,
                is_off_hours=True,
            )
            db.session.add(fa)
            db.session.commit()
            found = FileActivity.query.filter_by(user_id=u.id, is_sensitive=True).first()
            assert found is not None
            assert found.is_sensitive is True


# ══════════════════════════════════════════════════════════════════════════════
# 4. Alert Model Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestAlertModel:
    def test_create_security_alert(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.models.alert import SecurityAlert
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip()
            alert = SecurityAlert(
                user_id=u.id,
                alert_type='brute_force',
                severity='high',
                title='Test Brute Force Alert',
                description='Multiple failed login attempts detected.',
                status='open',
            )
            db.session.add(alert)
            db.session.commit()
            found = SecurityAlert.query.filter_by(user_id=u.id, alert_type='brute_force').first()
            assert found is not None
            assert found.severity == 'high'
            assert found.status == 'open'

    def test_severity_badge_class(self, app, db):
        with app.app_context():
            from app.models.alert import SecurityAlert
            a = SecurityAlert(
                user_id=1, alert_type='test', severity='critical',
                title='T', description='T', status='open',
            )
            assert a.severity_badge_class == 'badge-critical'


# ══════════════════════════════════════════════════════════════════════════════
# 5. Utility / Monitor Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestMonitorUtils:
    def test_is_sensitive_true(self):
        from app.utils.monitor import is_sensitive
        assert is_sensitive('/home/shared/confidential/salary.xlsx') is True
        assert is_sensitive('/etc/passwd') is True
        assert is_sensitive('/root/.ssh/id_rsa') is True

    def test_is_sensitive_false(self):
        from app.utils.monitor import is_sensitive
        assert is_sensitive('/home/user/notes.txt') is False
        assert is_sensitive('/var/log/app.log') is False

    def test_is_sensitive_extension(self):
        from app.utils.monitor import is_sensitive
        assert is_sensitive('/home/user/cert.pem') is True
        assert is_sensitive('/backup/keystore.p12') is True


# ══════════════════════════════════════════════════════════════════════════════
# 6. Risk Scoring Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestRiskScoring:
    def test_score_to_level_low(self):
        from app.utils.risk import _score_to_level
        assert _score_to_level(0)   == 'low'
        assert _score_to_level(25)  == 'low'

    def test_score_to_level_medium(self):
        from app.utils.risk import _score_to_level
        assert _score_to_level(26)  == 'medium'
        assert _score_to_level(50)  == 'medium'

    def test_score_to_level_high(self):
        from app.utils.risk import _score_to_level
        assert _score_to_level(51)  == 'high'
        assert _score_to_level(75)  == 'high'

    def test_score_to_level_critical(self):
        from app.utils.risk import _score_to_level
        assert _score_to_level(76)  == 'critical'
        assert _score_to_level(100) == 'critical'

    def test_recalculate_risk_returns_dict(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.utils.risk import recalculate_risk
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip()
            result = recalculate_risk(u.id)
            assert isinstance(result, dict)
            assert 'score' in result
            assert 'level' in result
            assert 0.0 <= result['score'] <= 100.0


# ══════════════════════════════════════════════════════════════════════════════
# 7. ML / Isolation Forest Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestMLDetector:
    def test_generate_synthetic_data_shape(self):
        from app.ml.detector import _generate_synthetic_data, FEATURE_NAMES
        df = _generate_synthetic_data(n_normal=50, n_anomalous=5)
        assert len(df) == 55
        for col in FEATURE_NAMES:
            assert col in df.columns

    def test_train_model_creates_files(self, ctx):
        from app.ml.detector import train_model, MODEL_FILE, SCALER_FILE
        result = train_model(contamination=0.1, n_estimators=10)
        assert os.path.exists(MODEL_FILE)
        assert os.path.exists(SCALER_FILE)
        assert 'n_samples' in result
        assert result['n_samples'] > 0

    def test_predict_anomaly_returns_dict(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.ml.detector import predict_anomaly
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip()
            result = predict_anomaly(u.id)
            assert 'anomaly_score' in result
            assert 'is_anomalous' in result
            assert isinstance(result['is_anomalous'], bool)
            assert isinstance(result['anomaly_score'], float)

    def test_feature_vector_shape(self, app, db):
        with app.app_context():
            from app.models.user import User
            from app.ml.detector import build_feature_vector, FEATURE_NAMES
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip()
            vec = build_feature_vector(u.id)
            assert vec.shape == (1, len(FEATURE_NAMES))

    def test_anomaly_score_range(self, app, db):
        """Isolation Forest scores are typically in [-0.5, 0.1]"""
        with app.app_context():
            from app.models.user import User
            from app.ml.detector import predict_anomaly, train_model
            train_model(n_estimators=10)
            u = User.query.filter_by(username='testuser_01').first()
            if not u:
                pytest.skip()
            result = predict_anomaly(u.id)
            # Score should be a reasonable float
            assert -1.0 <= result['anomaly_score'] <= 1.0


# ══════════════════════════════════════════════════════════════════════════════
# 8. Authentication Route Tests
# ══════════════════════════════════════════════════════════════════════════════
class TestAuthRoutes:
    def test_login_page_loads(self, client):
        resp = client.get('/auth/login')
        assert resp.status_code == 200
        assert b'ThreatGuard' in resp.data or b'Sign In' in resp.data

    def test_login_wrong_credentials(self, client):
        resp = client.post('/auth/login', data={
            'username': 'nobody', 'password': 'wrong'
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'Invalid' in resp.data

    def test_dashboard_redirects_unauthenticated(self, client):
        resp = client.get('/', follow_redirects=False)
        assert resp.status_code in (302, 401)

    def test_login_valid_admin(self, client):
        resp = client.post('/auth/login', data={
            'username': 'admin', 'password': 'Admin@1234'
        }, follow_redirects=True)
        assert resp.status_code == 200


# ══════════════════════════════════════════════════════════════════════════════
# 9. API Endpoint Tests
# ══════════════════════════════════════════════════════════════════════════════
@pytest.fixture(scope='class')
def api_app():
    """Isolated app instance for API tests."""
    import os as _os
    _os.environ['DATABASE_URL'] = 'sqlite:///:memory:'
    from app.factory import create_app
    application = create_app('development')
    application.config['TESTING'] = True
    application.config['WTF_CSRF_ENABLED'] = False
    application.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    from app.extensions import db as _db
    with application.app_context():
        _db.create_all()
    return application


class TestAPIEndpoints:
    """Each test gets its own fresh client."""

    def test_api_requires_authentication(self, api_app):
        """A new client with no session must be redirected (302) or forbidden (403)."""
        c = api_app.test_client()
        resp = c.post('/api/v1/ml/train', follow_redirects=False)
        assert resp.status_code in (302, 403)

    def test_api_overview_authenticated(self, api_app):
        c = api_app.test_client()
        c.post('/auth/login', data={'username': 'admin', 'password': 'Admin@1234'})
        resp = c.get('/api/v1/stats/overview')
        assert resp.status_code == 200
        data = resp.get_json()
        assert 'total_users' in data
        assert 'open_alerts' in data

    def test_api_risk_distribution(self, api_app):
        c = api_app.test_client()
        c.post('/auth/login', data={'username': 'admin', 'password': 'Admin@1234'})
        resp = c.get('/api/v1/stats/risk-distribution')
        assert resp.status_code == 200
        data = resp.get_json()
        for level in ('low', 'medium', 'high', 'critical'):
            assert level in data

    def test_api_login_trend(self, api_app):
        c = api_app.test_client()
        c.post('/auth/login', data={'username': 'admin', 'password': 'Admin@1234'})
        resp = c.get('/api/v1/stats/login-trend?days=7')
        assert resp.status_code == 200
        data = resp.get_json()
        assert 'labels' in data
        assert 'total' in data


# ══════════════════════════════════════════════════════════════════════════════
# 10. Train Script Integration Test
# ══════════════════════════════════════════════════════════════════════════════
class TestTrainScript:
    def test_generate_dataset(self):
        """Import and run the standalone training dataset generator."""
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "train_model",
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "train_model.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        df = mod.generate_dataset(n_normal=20, n_anomalous=5)
        assert len(df) == 25
        assert 'label' in df.columns
        assert set(df['label'].unique()).issubset({0, 1})
