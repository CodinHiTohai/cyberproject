from datetime import datetime
from app.extensions import db


class LoginActivity(db.Model):
    __tablename__ = 'login_activity'

    id               = db.Column(db.Integer, primary_key=True)
    user_id          = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    ip_address       = db.Column(db.String(45))
    user_agent       = db.Column(db.String(255))
    status           = db.Column(db.Enum('success', 'failed', 'locked'), nullable=False)
    failure_reason   = db.Column(db.String(200))
    login_time       = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    logout_time      = db.Column(db.DateTime)
    session_duration = db.Column(db.Integer)
    is_off_hours     = db.Column(db.Boolean, nullable=False, default=False)
    is_anomalous     = db.Column(db.Boolean, nullable=False, default=False)
    anomaly_score    = db.Column(db.Float)

    def to_dict(self):
        return {
            'id':               self.id,
            'user_id':          self.user_id,
            'ip_address':       self.ip_address,
            'status':           self.status,
            'failure_reason':   self.failure_reason,
            'login_time':       self.login_time.isoformat(),
            'logout_time':      self.logout_time.isoformat() if self.logout_time else None,
            'session_duration': self.session_duration,
            'is_off_hours':     self.is_off_hours,
            'is_anomalous':     self.is_anomalous,
            'anomaly_score':    self.anomaly_score,
        }


class FileActivity(db.Model):
    __tablename__ = 'file_activity'

    id            = db.Column(db.Integer, primary_key=True)
    user_id       = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    file_path     = db.Column(db.String(500), nullable=False)
    file_name     = db.Column(db.String(255), nullable=False)
    operation     = db.Column(db.Enum('read', 'write', 'delete', 'copy', 'move', 'execute'), nullable=False)
    file_size     = db.Column(db.BigInteger)
    is_sensitive  = db.Column(db.Boolean, nullable=False, default=False)
    access_time   = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    is_off_hours  = db.Column(db.Boolean, nullable=False, default=False)
    is_anomalous  = db.Column(db.Boolean, nullable=False, default=False)
    anomaly_score = db.Column(db.Float)

    def to_dict(self):
        return {
            'id':            self.id,
            'user_id':       self.user_id,
            'file_name':     self.file_name,
            'file_path':     self.file_path,
            'operation':     self.operation,
            'file_size':     self.file_size,
            'is_sensitive':  self.is_sensitive,
            'access_time':   self.access_time.isoformat(),
            'is_off_hours':  self.is_off_hours,
            'is_anomalous':  self.is_anomalous,
            'anomaly_score': self.anomaly_score,
        }


class SystemActivity(db.Model):
    __tablename__ = 'system_activity'

    id            = db.Column(db.Integer, primary_key=True)
    user_id       = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    activity_type = db.Column(db.String(100), nullable=False, index=True)
    description   = db.Column(db.Text)
    source_ip     = db.Column(db.String(45))
    resource      = db.Column(db.String(300))
    action        = db.Column(db.String(100))
    result        = db.Column(db.Enum('success', 'failure', 'blocked'), nullable=False, default='success')
    activity_time = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    is_anomalous  = db.Column(db.Boolean, nullable=False, default=False)
    anomaly_score = db.Column(db.Float)

    def to_dict(self):
        return {
            'id':            self.id,
            'user_id':       self.user_id,
            'activity_type': self.activity_type,
            'description':   self.description,
            'source_ip':     self.source_ip,
            'resource':      self.resource,
            'action':        self.action,
            'result':        self.result,
            'activity_time': self.activity_time.isoformat(),
            'is_anomalous':  self.is_anomalous,
            'anomaly_score': self.anomaly_score,
        }
