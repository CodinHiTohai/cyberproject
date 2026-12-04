"""
Demo data generator — creates realistic synthetic activity records for demonstration.
NOTE: All data is synthetic and simulated. No real attacks are performed or claimed.
"""
import random
from datetime import datetime, timedelta
from app.extensions import db
from app.models.user import User
from app.models.activity import LoginActivity, FileActivity, SystemActivity
from app.models.alert import SecurityAlert

SAMPLE_IPS = ['192.168.1.10', '192.168.1.15', '10.0.0.5', '172.16.0.1',
              '192.168.2.50', '10.10.0.20', '203.0.113.42']

SAMPLE_FILES = [
    ('/home/shared/reports/Q4_financials.xlsx',       'write',   True),
    ('/home/shared/hr/employee_salaries.csv',          'read',    True),
    ('/var/log/auth.log',                              'read',    True),
    ('/home/user/documents/project_plan.docx',         'read',    False),
    ('/home/shared/legal/NDA_template.docx',           'read',    True),
    ('/tmp/backup_2024.tar.gz',                        'copy',    False),
    ('/etc/passwd',                                    'read',    True),
    ('/home/shared/sales/client_database.csv',         'write',   True),
    ('/home/user/pictures/screenshot.png',             'read',    False),
    ('/home/shared/engineering/source_code.zip',       'copy',    True),
    ('/home/user/desktop/notes.txt',                   'write',   False),
    ('/home/shared/confidential/merger_plans.pptx',    'read',    True),
    ('/home/shared/hr/resignation_letters/',           'delete',  True),
    ('/home/shared/finance/invoices/invoice_091.pdf',  'read',    False),
    ('/root/.ssh/id_rsa',                              'read',    True),
]

SAMPLE_ACTIVITIES = [
    ('privilege_escalation', 'User attempted to escalate privileges',    'sudo su', 'blocked'),
    ('usb_insert',           'USB storage device connected',              '/dev/sdb1', 'success'),
    ('vpn_connect',          'VPN connection established',                'vpn.company.local', 'success'),
    ('remote_access',        'Remote desktop session initiated',          'RDP:192.168.1.10', 'success'),
    ('software_install',     'Unauthorized software installation attempt','nmap v7.9', 'blocked'),
    ('port_scan',            'Port scan detected from workstation',       '192.168.1.0/24', 'failure'),
    ('data_export',          'Large data export to external drive',       '/dev/sdc1', 'success'),
    ('config_change',        'System configuration file modified',        '/etc/sudoers', 'success'),
]


def generate_demo_data(days_back: int = 14) -> dict:
    """Generate synthetic activity data for all users."""
    rng        = random.Random(42)
    users      = User.query.all()
    total      = {'logins': 0, 'files': 0, 'system': 0, 'alerts': 0}

    for user in users:
        is_high_risk = user.risk_level in ('high', 'critical')
        n_days       = days_back

        for d in range(n_days):
            day_offset = datetime.utcnow() - timedelta(days=d)

            # Normal users: 1-3 logins/day; high-risk: 2-8
            n_logins = rng.randint(2, 8) if is_high_risk else rng.randint(1, 3)
            for _ in range(n_logins):
                hour       = rng.randint(0, 23) if is_high_risk else rng.randint(7, 19)
                minute     = rng.randint(0, 59)
                ts         = day_offset.replace(hour=hour, minute=minute, second=0, microsecond=0)
                off_hours  = hour < 7 or hour >= 20
                # High-risk: more failures
                status     = 'failed' if (is_high_risk and rng.random() < 0.4) else 'success'
                duration   = rng.randint(60, 600) if status == 'failed' else rng.randint(1800, 28800)
                login = LoginActivity(
                    user_id=user.id,
                    ip_address=rng.choice(SAMPLE_IPS),
                    user_agent='Mozilla/5.0 (Demo)',
                    status=status,
                    failure_reason='Invalid password' if status == 'failed' else None,
                    login_time=ts,
                    session_duration=duration,
                    is_off_hours=off_hours,
                    is_anomalous=is_high_risk and rng.random() < 0.3,
                    anomaly_score=rng.uniform(-0.5, -0.05) if is_high_risk else rng.uniform(-0.05, 0.1),
                )
                db.session.add(login)
                total['logins'] += 1

            # File operations
            n_files = rng.randint(10, 50) if is_high_risk else rng.randint(2, 15)
            for _ in range(n_files):
                hour      = rng.randint(0, 23) if is_high_risk else rng.randint(7, 19)
                ts        = day_offset.replace(hour=hour, minute=rng.randint(0, 59),
                                               second=rng.randint(0, 59), microsecond=0)
                f_path, f_op, f_sens = rng.choice(SAMPLE_FILES)
                # High-risk users more likely to hit sensitive files
                if is_high_risk and rng.random() < 0.5:
                    f_path, f_op, f_sens = rng.choice(
                        [x for x in SAMPLE_FILES if x[2]])  # only sensitive
                off_h = hour < 7 or hour >= 20
                file = FileActivity(
                    user_id=user.id,
                    file_path=f_path,
                    file_name=f_path.split('/')[-1],
                    operation=f_op,
                    file_size=rng.randint(1024, 10 * 1024 * 1024),
                    is_sensitive=f_sens,
                    access_time=ts,
                    is_off_hours=off_h,
                    is_anomalous=is_high_risk and rng.random() < 0.25,
                    anomaly_score=rng.uniform(-0.4, 0.0) if is_high_risk else rng.uniform(0.0, 0.1),
                )
                db.session.add(file)
                total['files'] += 1

            # System events (every few days)
            if rng.random() < (0.6 if is_high_risk else 0.2):
                atype, desc, res, result = rng.choice(SAMPLE_ACTIVITIES)
                ts = day_offset.replace(hour=rng.randint(0, 23),
                                        minute=rng.randint(0, 59), second=0, microsecond=0)
                sys_ev = SystemActivity(
                    user_id=user.id,
                    activity_type=atype,
                    description=desc,
                    source_ip=rng.choice(SAMPLE_IPS),
                    resource=res,
                    action=atype,
                    result=result,
                    activity_time=ts,
                    is_anomalous=result == 'blocked',
                )
                db.session.add(sys_ev)
                total['system'] += 1

        # Generate alerts for high-risk users
        if is_high_risk:
            alert_scenarios = [
                ('brute_force',         'high',     'Multiple Failed Login Attempts',
                 f'User {user.username} had repeated failed logins within a short period.'),
                ('off_hours_access',    'medium',   'Off-Hours System Access Detected',
                 f'User {user.username} accessed the system outside business hours multiple times.'),
                ('sensitive_file_access','high',    'Sensitive File Access Detected',
                 f'User {user.username} accessed confidential financial/HR files.'),
                ('data_exfiltration',   'critical', 'Potential Data Exfiltration Detected',
                 f'User {user.username} performed high-volume file copy/export operations.'),
            ]
            for atype, sev, title, desc in rng.sample(alert_scenarios, k=2):
                alert = SecurityAlert(
                    user_id=user.id,
                    alert_type=atype,
                    severity=sev,
                    title=title,
                    description=desc,
                    status='open',
                    created_at=datetime.utcnow() - timedelta(days=rng.randint(0, 7)),
                )
                db.session.add(alert)
                total['alerts'] += 1

    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        return {'error': str(e)}

    return total
