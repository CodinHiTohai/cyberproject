"""
PDF report generation and HTML report routes.
"""
import io
from datetime import datetime, timedelta
from flask import Blueprint, render_template, send_file, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app.extensions import db
from app.models.user import User
from app.models.activity import LoginActivity, FileActivity, SystemActivity
from app.models.alert import SecurityAlert, RiskScoreHistory

reports_bp = Blueprint('reports', __name__, url_prefix='/reports')


def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Administrator access required.', 'danger')
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated


@reports_bp.route('/')
@login_required
@_admin_required
def index():
    users = User.query.order_by(User.risk_score.desc()).all()
    return render_template('reports/index.html', users=users)


@reports_bp.route('/pdf/summary')
@login_required
@_admin_required
def pdf_summary():
    """Generate a full system security summary PDF."""
    buf = _build_summary_pdf()
    return send_file(
        buf,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'security_summary_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.pdf',
    )


@reports_bp.route('/pdf/user/<int:user_id>')
@login_required
@_admin_required
def pdf_user(user_id):
    """Generate a per-user activity report PDF."""
    user = User.query.get_or_404(user_id)
    buf  = _build_user_pdf(user)
    return send_file(
        buf,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'user_report_{user.username}_{datetime.utcnow().strftime("%Y%m%d")}.pdf',
    )


# ── PDF builders ─────────────────────────────────────────────────────────────

def _build_summary_pdf() -> io.BytesIO:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            topMargin=15*mm, bottomMargin=15*mm,
                            leftMargin=15*mm, rightMargin=15*mm)

    styles = getSampleStyleSheet()
    h1     = ParagraphStyle('h1', parent=styles['Heading1'],
                            fontSize=18, spaceAfter=6, alignment=TA_CENTER,
                            textColor=colors.HexColor('#0d1b2a'))
    h2     = ParagraphStyle('h2', parent=styles['Heading2'],
                            fontSize=13, spaceAfter=4,
                            textColor=colors.HexColor('#1a3a5c'))
    normal = ParagraphStyle('norm', parent=styles['Normal'],
                            fontSize=9, spaceAfter=2)
    muted  = ParagraphStyle('muted', parent=styles['Normal'],
                            fontSize=8, textColor=colors.gray)

    story = []

    # Title
    story.append(Paragraph('AI-Based Insider Threat Detection System', h1))
    story.append(Paragraph('Security Summary Report', h2))
    story.append(Paragraph(f'Generated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}', muted))
    story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#1a3a5c')))
    story.append(Spacer(1, 6*mm))

    # Overview stats
    total_users   = User.query.count()
    high_risk     = User.query.filter(User.risk_level.in_(['high', 'critical'])).count()
    open_alerts   = SecurityAlert.query.filter_by(status='open').count()
    total_logins  = LoginActivity.query.count()
    failed_logins = LoginActivity.query.filter_by(status='failed').count()
    total_files   = FileActivity.query.count()

    story.append(Paragraph('1. Executive Summary', h2))
    summary_data = [
        ['Metric',                 'Value'],
        ['Total Users',            str(total_users)],
        ['High / Critical Risk Users', str(high_risk)],
        ['Open Security Alerts',   str(open_alerts)],
        ['Total Login Events',     str(total_logins)],
        ['Failed Login Events',    str(failed_logins)],
        ['Total File Operations',  str(total_files)],
    ]
    t = Table(summary_data, colWidths=[100*mm, 60*mm])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a3a5c')),
        ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
        ('FONTSIZE',   (0, 0), (-1, 0), 10),
        ('FONTSIZE',   (0, 1), (-1, -1), 9),
        ('GRID',       (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f7f8fa')]),
        ('ALIGN',      (1, 0), (1, -1), 'CENTER'),
        ('VALIGN',     (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING',    (0, 0), (-1, -1), 5),
    ]))
    story.append(t)
    story.append(Spacer(1, 6*mm))

    # High-risk users table
    story.append(Paragraph('2. High-Risk Users', h2))
    users_at_risk = User.query.filter(
        User.risk_level.in_(['high', 'critical'])
    ).order_by(User.risk_score.desc()).all()

    if users_at_risk:
        user_data = [['Username', 'Department', 'Risk Score', 'Risk Level', 'Last Login']]
        for u in users_at_risk:
            user_data.append([
                u.username,
                u.department or '—',
                f'{u.risk_score:.1f}',
                u.risk_level.upper(),
                u.last_login.strftime('%Y-%m-%d %H:%M') if u.last_login else 'Never',
            ])
        t2 = Table(user_data, colWidths=[45*mm, 40*mm, 25*mm, 25*mm, 40*mm])
        t2.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#c0392b')),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('FONTSIZE',   (0, 0), (-1, -1), 8),
            ('GRID',       (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fff5f5')]),
            ('ALIGN',      (2, 0), (3, -1), 'CENTER'),
            ('VALIGN',     (0, 0), (-1, -1), 'MIDDLE'),
            ('PADDING',    (0, 0), (-1, -1), 4),
        ]))
        story.append(t2)
    else:
        story.append(Paragraph('No high-risk users detected.', normal))
    story.append(Spacer(1, 6*mm))

    # Recent open alerts
    story.append(Paragraph('3. Recent Open Security Alerts', h2))
    recent_alerts = SecurityAlert.query.filter_by(status='open').order_by(
        SecurityAlert.created_at.desc()
    ).limit(15).all()

    if recent_alerts:
        alert_data = [['Title', 'Severity', 'Type', 'Created']]
        for a in recent_alerts:
            alert_data.append([
                a.title[:60],
                a.severity.upper(),
                a.alert_type,
                a.created_at.strftime('%Y-%m-%d %H:%M'),
            ])
        t3 = Table(alert_data, colWidths=[80*mm, 25*mm, 40*mm, 35*mm])
        t3.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e67e22')),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('FONTSIZE',   (0, 0), (-1, -1), 8),
            ('GRID',       (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fffaf5')]),
            ('VALIGN',     (0, 0), (-1, -1), 'MIDDLE'),
            ('PADDING',    (0, 0), (-1, -1), 4),
        ]))
        story.append(t3)
    else:
        story.append(Paragraph('No open alerts.', normal))

    story.append(Spacer(1, 8*mm))
    story.append(HRFlowable(width='100%', thickness=0.5, color=colors.grey))
    story.append(Spacer(1, 2*mm))
    story.append(Paragraph(
        'Report generated by AI-Based Insider Threat Detection System — B.Tech Final Year Project',
        muted
    ))

    doc.build(story)
    buf.seek(0)
    return buf


def _build_user_pdf(user) -> io.BytesIO:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            topMargin=15*mm, bottomMargin=15*mm,
                            leftMargin=15*mm, rightMargin=15*mm)
    styles = getSampleStyleSheet()
    h1    = ParagraphStyle('h1', parent=styles['Heading1'], fontSize=16, alignment=TA_CENTER,
                           spaceAfter=4, textColor=colors.HexColor('#0d1b2a'))
    h2    = ParagraphStyle('h2', parent=styles['Heading2'], fontSize=12, spaceAfter=3,
                           textColor=colors.HexColor('#1a3a5c'))
    normal = ParagraphStyle('norm', parent=styles['Normal'], fontSize=9, spaceAfter=2)
    muted  = ParagraphStyle('muted', parent=styles['Normal'], fontSize=8, textColor=colors.gray)

    story = []
    story.append(Paragraph('User Activity Report', h1))
    story.append(Paragraph(f'User: {user.full_name or user.username} ({user.username})', h2))
    story.append(Paragraph(
        f'Department: {user.department or "N/A"} | Role: {user.role.upper()} | '
        f'Risk Level: {user.risk_level.upper()} ({user.risk_score:.1f})', normal))
    story.append(Paragraph(f'Generated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}', muted))
    story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#1a3a5c')))
    story.append(Spacer(1, 4*mm))

    # Login history
    cutoff = datetime.utcnow() - timedelta(days=30)
    logins = LoginActivity.query.filter(
        LoginActivity.user_id == user.id,
        LoginActivity.login_time >= cutoff,
    ).order_by(LoginActivity.login_time.desc()).limit(20).all()

    story.append(Paragraph('Login Activity (Last 30 Days)', h2))
    if logins:
        login_data = [['Time', 'Status', 'IP Address', 'Off-Hours', 'Anomalous']]
        for l in logins:
            login_data.append([
                l.login_time.strftime('%Y-%m-%d %H:%M'),
                l.status.upper(),
                l.ip_address or '—',
                'Yes' if l.is_off_hours else 'No',
                'YES' if l.is_anomalous else 'No',
            ])
        t = Table(login_data, colWidths=[42*mm, 22*mm, 35*mm, 22*mm, 22*mm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a3a5c')),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('FONTSIZE',   (0, 0), (-1, -1), 8),
            ('GRID',       (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f7f8fa')]),
            ('ALIGN',      (1, 1), (-1, -1), 'CENTER'),
            ('PADDING',    (0, 0), (-1, -1), 3),
        ]))
        story.append(t)
    else:
        story.append(Paragraph('No login activity in last 30 days.', normal))
    story.append(Spacer(1, 4*mm))

    # File activity
    files = FileActivity.query.filter(
        FileActivity.user_id == user.id,
        FileActivity.access_time >= cutoff,
    ).order_by(FileActivity.access_time.desc()).limit(15).all()

    story.append(Paragraph('File Activity (Last 30 Days)', h2))
    if files:
        file_data = [['Time', 'File', 'Operation', 'Sensitive', 'Off-Hours']]
        for f in files:
            file_data.append([
                f.access_time.strftime('%Y-%m-%d %H:%M'),
                f.file_name[:35],
                f.operation.upper(),
                'Yes' if f.is_sensitive else 'No',
                'Yes' if f.is_off_hours else 'No',
            ])
        t2 = Table(file_data, colWidths=[38*mm, 60*mm, 22*mm, 20*mm, 20*mm])
        t2.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2c5f8a')),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('FONTSIZE',   (0, 0), (-1, -1), 8),
            ('GRID',       (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f7f8fa')]),
            ('ALIGN',      (2, 1), (-1, -1), 'CENTER'),
            ('PADDING',    (0, 0), (-1, -1), 3),
        ]))
        story.append(t2)
    else:
        story.append(Paragraph('No file activity in last 30 days.', normal))

    story.append(Spacer(1, 6*mm))
    story.append(HRFlowable(width='100%', thickness=0.5, color=colors.grey))
    story.append(Paragraph(
        'AI-Based Insider Threat Detection System — B.Tech Final Year Project', muted))

    doc.build(story)
    buf.seek(0)
    return buf
