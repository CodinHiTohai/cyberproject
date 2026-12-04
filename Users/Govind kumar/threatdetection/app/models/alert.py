from datetime import datetime
from app.extensions import db


class SecurityAlert(db.Model):
    __tablename__ = 'security_alerts'

    id               = db.Column(db.Integer, primary_key=True)
    user_id          = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    alert_type       = db.Column(db.String(100), nullable=False)
    severity         = db.Column(db.Enum('low', 'medium', 'high', 'critical'), nullable=False, default='medium', index=True)
    title            = db.Column(db.String(255), nullable=False)
    description      = db.Column(db.Text, nullable=False)
    evidence         = db.Column(db.Text)   # JSON string
    status           = db.Column(db.Enum('open', 'investigating', 'resolved', 'false_positive'),
                                 nullable=False, default='open', index=True)
    created_at       = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    resolved_at      = db.Column(db.DateTime)
    resolved_by      = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'))
    resolution_note  = db.Column(db.Text)

    resolver = db.relationship('User', foreign_keys=[resolved_by], lazy='joined')

    @property
    def severity_badge_class(self):
        return {
            'low':      'badge-info',
            'medium':   'badge-warning',
            'high':     'badge-danger',
            'critical': 'badge-critical',
        }.get(self.severity, 'badge-secondary')

    def to_dict(self):
        return {
            'id':              self.id,
            'user_id':         self.user_id,
            'alert_type':      self.alert_type,
            'severity':        self.severity,
            'title':           self.title,
            'description':     self.description,
            'status':          self.status,
            'created_at':      self.created_at.isoformat(),
            'resolved_at':     self.resolved_at.isoformat() if self.resolved_at else None,
            'resolution_note': self.resolution_note,
        }


class RiskScoreHistory(db.Model):
    __tablename__ = 'risk_score_history'

    id                   = db.Column(db.Integer, primary_key=True)
    user_id              = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    risk_score           = db.Column(db.Float, nullable=False)
    risk_level           = db.Column(db.Enum('low', 'medium', 'high', 'critical'), nullable=False)
    contributing_factors = db.Column(db.Text)   # JSON string
    calculated_at        = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id':                   self.id,
            'user_id':              self.user_id,
            'risk_score':           self.risk_score,
            'risk_level':           self.risk_level,
            'contributing_factors': self.contributing_factors,
            'calculated_at':        self.calculated_at.isoformat(),
        }


class AuditLog(db.Model):
    __tablename__ = 'audit_log'

    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), index=True)
    action      = db.Column(db.String(200), nullable=False, index=True)
    target_type = db.Column(db.String(100))
    target_id   = db.Column(db.Integer)
    details     = db.Column(db.Text)
    ip_address  = db.Column(db.String(45))
    timestamp   = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
