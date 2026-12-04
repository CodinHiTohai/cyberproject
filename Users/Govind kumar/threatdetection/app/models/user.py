from datetime import datetime
from flask_login import UserMixin
from app.extensions import db, login_manager


class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80),  nullable=False, unique=True, index=True)
    email         = db.Column(db.String(120), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name     = db.Column(db.String(120))
    department    = db.Column(db.String(100))
    role          = db.Column(db.Enum('admin', 'user'), nullable=False, default='user')
    is_active     = db.Column(db.Boolean, nullable=False, default=True)
    is_locked     = db.Column(db.Boolean, nullable=False, default=False)
    risk_score    = db.Column(db.Float, nullable=False, default=0.0)
    risk_level    = db.Column(db.Enum('low', 'medium', 'high', 'critical'), nullable=False, default='low')
    last_login    = db.Column(db.DateTime)
    created_at    = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at    = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    login_activities  = db.relationship('LoginActivity',  backref='user', lazy='dynamic', cascade='all, delete-orphan')
    file_activities   = db.relationship('FileActivity',   backref='user', lazy='dynamic', cascade='all, delete-orphan')
    system_activities = db.relationship('SystemActivity', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    alerts            = db.relationship('SecurityAlert',  foreign_keys='SecurityAlert.user_id',
                                        backref='user', lazy='dynamic', cascade='all, delete-orphan')
    risk_history      = db.relationship('RiskScoreHistory', backref='user', lazy='dynamic', cascade='all, delete-orphan')

    @property
    def is_admin(self):
        return self.role == 'admin'

    @property
    def risk_badge_class(self):
        return {
            'low':      'badge-success',
            'medium':   'badge-warning',
            'high':     'badge-danger',
            'critical': 'badge-critical',
        }.get(self.risk_level, 'badge-secondary')

    def to_dict(self):
        return {
            'id':          self.id,
            'username':    self.username,
            'email':       self.email,
            'full_name':   self.full_name,
            'department':  self.department,
            'role':        self.role,
            'is_active':   self.is_active,
            'is_locked':   self.is_locked,
            'risk_score':  round(self.risk_score, 2),
            'risk_level':  self.risk_level,
            'last_login':  self.last_login.isoformat() if self.last_login else None,
            'created_at':  self.created_at.isoformat(),
        }

    def __repr__(self):
        return f'<User {self.username}>'


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))
