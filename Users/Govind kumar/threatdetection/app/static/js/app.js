/**
 * ThreatGuard AI — Application JavaScript
 * AI-Based Insider Threat Detection System
 */

// ── Clock ─────────────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('topbar-time');
  if (el) {
    const now = new Date();
    el.textContent = now.toUTCString().replace(' GMT', ' UTC');
  }
}
updateClock();
setInterval(updateClock, 1000);

// ── Sidebar toggle (mobile) ────────────────────────────────────────────────
function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  if (sb) sb.classList.toggle('open');
}

// ── Toast notification ─────────────────────────────────────────────────────
function showToast(message, type = 'info') {
  const toastEl = document.getElementById('app-toast');
  const bodyEl  = document.getElementById('toast-body');
  if (!toastEl || !bodyEl) return;

  const colors = {
    success: '#22c55e', error: '#ef4444', warning: '#f59e0b', info: '#00b4ff',
  };
  toastEl.style.background    = '#122337';
  toastEl.style.border        = `1px solid #1e3a5f`;
  toastEl.style.color         = '#e2e8f0';
  bodyEl.style.color          = colors[type] || colors.info;
  bodyEl.innerHTML = message;

  const toast = bootstrap.Toast.getOrCreateInstance(toastEl, { delay: 4000 });
  toast.show();
}

// ── Open alert count badge ─────────────────────────────────────────────────
function refreshAlertCount() {
  fetch('/api/v1/stats/overview')
    .then(r => r.json())
    .then(d => {
      const badge = document.getElementById('alert-count-badge');
      if (badge) {
        badge.textContent = d.open_alerts || 0;
        badge.style.display = d.open_alerts > 0 ? 'inline-block' : 'none';
      }
    })
    .catch(() => {});
}
refreshAlertCount();
setInterval(refreshAlertCount, 30000);

// ── ML: Train Model ────────────────────────────────────────────────────────
function trainML(e) {
  if (e) e.preventDefault();
  const btn = e ? e.currentTarget : null;
  if (btn) { btn.disabled = true; btn.innerHTML = '<i class="bi bi-hourglass-split me-1"></i>Training…'; }

  setAiStatus('training');
  showToast('<i class="bi bi-cpu me-1"></i>Training Isolation Forest model…', 'info');

  fetch('/api/v1/ml/train', { method: 'POST', headers: { 'X-CSRFToken': getCsrf() } })
    .then(r => r.json())
    .then(d => {
      if (d.status === 'success') {
        showToast(`<i class="bi bi-check-circle me-1"></i>Model trained on ${d.metadata.n_samples} samples!`, 'success');
        setAiStatus('ready');
      } else {
        showToast(`<i class="bi bi-x-circle me-1"></i>Training failed: ${d.message}`, 'error');
        setAiStatus('error');
      }
    })
    .catch(err => {
      showToast('Network error during training.', 'error');
      setAiStatus('error');
    })
    .finally(() => {
      if (btn) { btn.disabled = false; btn.innerHTML = '<i class="bi bi-cpu me-2"></i>Train Isolation Forest'; }
    });
}

// ── ML: Run Detection ──────────────────────────────────────────────────────
function runDetection(e) {
  if (e) e.preventDefault();
  const btn = e ? e.currentTarget : null;
  if (btn) { btn.disabled = true; btn.innerHTML = '<i class="bi bi-hourglass-split me-1"></i>Analysing…'; }

  showToast('<i class="bi bi-activity me-1"></i>Running anomaly detection on all users…', 'info');

  fetch('/api/v1/ml/predict-all', { method: 'POST', headers: { 'X-CSRFToken': getCsrf() } })
    .then(r => r.json())
    .then(d => {
      if (d.status === 'success') {
        showToast(
          `<i class="bi bi-check-circle me-1"></i>Detection complete: ${d.anomalous}/${d.total} anomalous users found.`,
          d.anomalous > 0 ? 'warning' : 'success'
        );
        setTimeout(() => location.reload(), 1500);
      } else {
        showToast(`Detection failed: ${d.message}`, 'error');
      }
    })
    .catch(() => showToast('Network error during detection.', 'error'))
    .finally(() => {
      if (btn) { btn.disabled = false; btn.innerHTML = '<i class="bi bi-activity me-2"></i>Run Anomaly Detection'; }
    });
}

// ── Simulate demo data ─────────────────────────────────────────────────────
function simulateData(e) {
  if (e) e.preventDefault();
  const btn = e ? e.currentTarget : null;
  if (btn) { btn.disabled = true; btn.innerHTML = '<i class="bi bi-hourglass-split me-1"></i>Generating…'; }

  showToast('<i class="bi bi-database-add me-1"></i>Generating synthetic demo data…', 'info');

  fetch('/api/v1/simulate/data', { method: 'POST', headers: { 'X-CSRFToken': getCsrf() } })
    .then(r => r.json())
    .then(d => {
      if (d.status === 'success') {
        const s = d.summary;
        showToast(
          `<i class="bi bi-check-circle me-1"></i>Generated: ${s.logins} logins, ${s.files} file ops, ${s.alerts} alerts.`,
          'success'
        );
        setTimeout(() => location.reload(), 1500);
      } else {
        showToast(`Simulation failed: ${d.message}`, 'error');
      }
    })
    .catch(() => showToast('Network error.', 'error'))
    .finally(() => {
      if (btn) { btn.disabled = false; btn.innerHTML = '<i class="bi bi-database-add me-2"></i>Generate Demo Data'; }
    });
}

// ── AI Status indicator ────────────────────────────────────────────────────
function setAiStatus(status) {
  const dot  = document.getElementById('ai-dot');
  const text = document.getElementById('ai-status-text');
  const labels = {
    ready:    ['active', 'Model ready — Isolation Forest loaded'],
    training: ['',       'Training model…'],
    error:    ['error',  'Model error — retrain required'],
    idle:     ['',       'Model status: not trained'],
  };
  if (!dot || !text) return;
  const [cls, msg] = labels[status] || labels.idle;
  dot.className = 'ai-status-dot' + (cls ? ' ' + cls : '');
  text.textContent = msg;
}

// ── CSRF helper ────────────────────────────────────────────────────────────
function getCsrf() {
  const el = document.querySelector('[name=csrf_token]');
  return el ? el.value : '';
}

// ── Auto-dismiss flash messages ────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.flash-msg').forEach(el => {
    setTimeout(() => {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
      if (bsAlert) bsAlert.close();
    }, 5000);
  });
});
