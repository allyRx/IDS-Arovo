/**
 * IDS-Arovo: Application Client du Tableau de Bord
 * ==================================================
 * Se connecte au backend via Socket.IO et affiche
 * les alertes de détection d'intrusion en temps réel.
 */

// ─────────────────────────────────────────────────────────
// Initialisation Socket.IO
// ─────────────────────────────────────────────────────────
const socket = io();

// ─────────────────────────────────────────────────────────
// État
// ─────────────────────────────────────────────────────────
let currentFilter = 'all';
let soundEnabled = true;
let allAlerts = [];
let currentStats = {
  total: 0,
  bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
  byType: {},
  bySource: {},
  timeline: [],
  topAttackers: {}
};

// ─────────────────────────────────────────────────────────
// Références DOM
// ─────────────────────────────────────────────────────────
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

const elements = {
  connectionStatus: $('#connection-status'),
  statusText: $('.status-text'),
  headerTime: $('#header-time'),
  btnClear: $('#btn-clear'),
  btnSound: $('#btn-sound'),
  statTotal: $('#stat-total-value'),
  statCritical: $('#stat-critical-value'),
  statHigh: $('#stat-high-value'),
  statMedium: $('#stat-medium-value'),
  statLow: $('#stat-low-value'),
  ringCritical: $('#ring-critical'),
  ringHigh: $('#ring-high'),
  ringMedium: $('#ring-medium'),
  ringLow: $('#ring-low'),
  alertFeed: $('#alert-feed'),
  alertEmpty: $('#alert-empty'),
  typeBars: $('#type-bars'),
  attackerList: $('#attacker-list'),
  toastContainer: $('#toast-container'),
  timelineCanvas: $('#timeline-canvas')
};

// ─────────────────────────────────────────────────────────
// Traductions
// ─────────────────────────────────────────────────────────
const SEVERITY_FR = {
  CRITICAL: 'CRITIQUE',
  HIGH: 'ÉLEVÉ',
  MEDIUM: 'MOYEN',
  LOW: 'FAIBLE',
  INFO: 'INFO'
};

const ALERT_TYPE_FR = {
  AUTH_FAILURE: { icon: '🔑', label: 'Échec d\'authentification' },
  AUTH_SUCCESS: { icon: '✅', label: 'Connexion réussie' },
  BRUTE_FORCE: { icon: '🔨', label: 'Force brute' },
  ROOT_ACCESS: { icon: '👑', label: 'Accès root' },
  SUDO_USAGE: { icon: '⚡', label: 'Utilisation sudo' },
  SQL_INJECTION: { icon: '💉', label: 'Injection SQL' },
  XSS_ATTACK: { icon: '⚠️', label: 'Attaque XSS' },
  DIR_TRAVERSAL: { icon: '📂', label: 'Traversée de répertoire' },
  PORT_SCAN: { icon: '🔍', label: 'Scan de ports' },
  DOS_ATTACK: { icon: '💣', label: 'Attaque DoS' },
  SCANNER_DETECTED: { icon: '🤖', label: 'Scanner détecté' },
  FILE_INTEGRITY: { icon: '📝', label: 'Intégrité des fichiers' },
  SUSPICIOUS_CONNECTION: { icon: '🔗', label: 'Connexion suspecte' },
  HIGH_CPU: { icon: '🌡️', label: 'CPU anormal' },
  HIGH_MEMORY: { icon: '💾', label: 'Mémoire élevée' },
  DISK_FULL: { icon: '💿', label: 'Disque plein' },
  SNORT_ALERT: { icon: '🐽', label: 'Alerte Snort' },
  REVERSE_SHELL: { icon: '🐚', label: 'Shell inversé' },
  AGENT_STATUS: { icon: '🛡️', label: 'Statut de l\'agent' }
};

// ─────────────────────────────────────────────────────────
// Événements Socket
// ─────────────────────────────────────────────────────────
socket.on('connect', () => {
  elements.connectionStatus.className = 'connection-status online';
  elements.statusText.textContent = 'Connecté';
  console.log('🟢 Connecté au serveur IDS-Arovo');
});

socket.on('disconnect', () => {
  elements.connectionStatus.className = 'connection-status offline';
  elements.statusText.textContent = 'Déconnecté';
  console.log('🔴 Déconnecté du serveur');
});

socket.on('init', (data) => {
  console.log('📦 Données initiales reçues :', data.alerts.length, 'alertes');
  allAlerts = data.alerts;
  currentStats = data.stats;
  renderAllAlerts();
  updateStats();
  updateTypeBars();
  updateAttackerList();
  renderTimeline();
});

socket.on('new_alert', (alert) => {
  console.log(`🚨 Nouvelle alerte : [${alert.severity}] ${alert.message}`);
  allAlerts.unshift(alert);

  if (allAlerts.length > 500) {
    allAlerts = allAlerts.slice(0, 500);
  }

  addAlertToFeed(alert, true);
  showToast(alert);
  playAlertSound(alert.severity);
});

socket.on('stats_update', (stats) => {
  currentStats = stats;
  updateStats();
  updateTypeBars();
  updateAttackerList();
  renderTimeline();
});

socket.on('alerts_cleared', () => {
  allAlerts = [];
  elements.alertFeed.innerHTML = '';
  showEmptyState();
});

// ─────────────────────────────────────────────────────────
// Fonctions de Rendu
// ─────────────────────────────────────────────────────────

function updateStats() {
  const s = currentStats;
  const lowInfo = (s.bySeverity.LOW || 0) + (s.bySeverity.INFO || 0);

  animateValue(elements.statTotal, s.total);
  animateValue(elements.statCritical, s.bySeverity.CRITICAL || 0);
  animateValue(elements.statHigh, s.bySeverity.HIGH || 0);
  animateValue(elements.statMedium, s.bySeverity.MEDIUM || 0);
  animateValue(elements.statLow, lowInfo);

  if (s.total > 0) {
    updateRing(elements.ringCritical, (s.bySeverity.CRITICAL || 0) / s.total * 100);
    updateRing(elements.ringHigh, (s.bySeverity.HIGH || 0) / s.total * 100);
    updateRing(elements.ringMedium, (s.bySeverity.MEDIUM || 0) / s.total * 100);
    updateRing(elements.ringLow, lowInfo / s.total * 100);
  }

  if (s.bySeverity.CRITICAL > 0) {
    const card = $('#stat-critical');
    card.classList.add('flash');
    setTimeout(() => card.classList.remove('flash'), 500);
  }
}

function animateValue(element, target) {
  const current = parseInt(element.textContent) || 0;
  if (current === target) return;

  const duration = 400;
  const start = performance.now();

  function update(now) {
    const elapsed = now - start;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    const value = Math.round(current + (target - current) * eased);
    element.textContent = value;
    if (progress < 1) requestAnimationFrame(update);
  }

  requestAnimationFrame(update);
}

function updateRing(element, percentage) {
  const circumference = 2 * Math.PI * 15.5;
  const strokeLength = (percentage / 100) * circumference;
  element.setAttribute('stroke-dasharray', `${strokeLength} ${circumference}`);
}

function addAlertToFeed(alert, isNew = false) {
  if (currentFilter !== 'all' && alert.severity !== currentFilter) return;

  if (elements.alertEmpty) {
    elements.alertEmpty.style.display = 'none';
  }

  const div = document.createElement('div');
  div.className = `alert-item severity-${alert.severity}${isNew ? ' new' : ''}`;
  div.dataset.alertId = alert.id;

  const time = new Date(alert.timestamp);
  const timeStr = time.toLocaleTimeString('fr-FR', { hour12: false });

  const sevFr = SEVERITY_FR[alert.severity] || alert.severity;
  const sourceLabel = formatSourceFr(alert.source);

  div.innerHTML = `
    <span class="alert-severity sev-${alert.severity}">${sevFr}</span>
    <div class="alert-body">
      <div class="alert-type">${formatAlertType(alert.type)}</div>
      <div class="alert-message">${escapeHtml(alert.message)}</div>
      <div class="alert-meta">
        <span>📡 ${sourceLabel}</span>
        ${alert.details?.source_ip ? `<span>🌐 ${alert.details.source_ip}</span>` : ''}
        <span>🖥️ ${alert.hostname || 'inconnu'}</span>
      </div>
      <div class="alert-details">${JSON.stringify(alert.details || {}, null, 2)}</div>
    </div>
    <span class="alert-time">${timeStr}</span>
  `;

  div.addEventListener('click', () => {
    div.classList.toggle('expanded');
  });

  if (elements.alertFeed.firstChild) {
    elements.alertFeed.insertBefore(div, elements.alertFeed.firstChild);
  } else {
    elements.alertFeed.appendChild(div);
  }

  if (isNew) {
    setTimeout(() => div.classList.remove('new'), 2000);
  }

  const items = elements.alertFeed.querySelectorAll('.alert-item');
  if (items.length > 200) {
    items[items.length - 1].remove();
  }
}

function renderAllAlerts() {
  elements.alertFeed.innerHTML = '';

  const filtered = currentFilter === 'all'
    ? allAlerts
    : allAlerts.filter(a => a.severity === currentFilter);

  if (filtered.length === 0) {
    showEmptyState();
    return;
  }

  filtered.slice(0, 100).forEach(alert => addAlertToFeed(alert, false));
}

function showEmptyState() {
  elements.alertFeed.innerHTML = `
    <div class="alert-empty" id="alert-empty">
      <div class="empty-icon">🛡️</div>
      <div class="empty-title">En attente d'alertes...</div>
      <div class="empty-text">Lancez les scripts d'attaque pour voir les détections en temps réel</div>
    </div>
  `;
}

function updateTypeBars() {
  const types = currentStats.byType;
  const entries = Object.entries(types).sort((a, b) => b[1] - a[1]);

  if (entries.length === 0) {
    elements.typeBars.innerHTML = '<div class="type-empty">Aucune attaque détectée</div>';
    return;
  }

  const maxCount = entries[0][1];

  elements.typeBars.innerHTML = entries.slice(0, 8).map(([type, count]) => {
    const pct = (count / maxCount * 100).toFixed(0);
    return `
      <div class="type-bar">
        <div class="type-bar-header">
          <span class="type-bar-name">${formatAlertType(type)}</span>
          <span class="type-bar-count">${count}</span>
        </div>
        <div class="type-bar-track">
          <div class="type-bar-fill" style="width: ${pct}%"></div>
        </div>
      </div>
    `;
  }).join('');
}

function updateAttackerList() {
  const attackers = currentStats.topAttackers;
  const entries = Object.entries(attackers).sort((a, b) => b[1] - a[1]);

  if (entries.length === 0) {
    elements.attackerList.innerHTML = '<div class="type-empty">Aucun attaquant détecté</div>';
    return;
  }

  elements.attackerList.innerHTML = entries.slice(0, 10).map(([ip, count]) => `
    <div class="attacker-item">
      <span class="attacker-ip">${ip}</span>
      <span class="attacker-count">${count} alertes</span>
    </div>
  `).join('');
}

// ─────────────────────────────────────────────────────────
// Graphique Chronologique (Canvas)
// ─────────────────────────────────────────────────────────
function renderTimeline() {
  const canvas = elements.timelineCanvas;
  if (!canvas) return;

  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.parentElement.getBoundingClientRect();

  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  canvas.style.width = rect.width + 'px';
  canvas.style.height = rect.height + 'px';
  ctx.scale(dpr, dpr);

  const width = rect.width;
  const height = rect.height;
  const data = currentStats.timeline || [];

  ctx.clearRect(0, 0, width, height);

  if (data.length < 2) {
    ctx.fillStyle = 'rgba(148, 163, 184, 0.3)';
    ctx.font = '13px Inter';
    ctx.textAlign = 'center';
    ctx.fillText('En attente de données...', width / 2, height / 2);
    return;
  }

  const padding = { top: 20, right: 20, bottom: 30, left: 40 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;

  const maxVal = Math.max(...data.map(d => d.count), 1);
  const stepX = chartWidth / (data.length - 1);

  // Lignes de grille
  ctx.strokeStyle = 'rgba(255, 255, 255, 0.04)';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padding.top + (chartHeight / 4) * i;
    ctx.beginPath();
    ctx.moveTo(padding.left, y);
    ctx.lineTo(width - padding.right, y);
    ctx.stroke();

    ctx.fillStyle = 'rgba(148, 163, 184, 0.5)';
    ctx.font = '10px JetBrains Mono';
    ctx.textAlign = 'right';
    const val = Math.round(maxVal - (maxVal / 4) * i);
    ctx.fillText(val, padding.left - 8, y + 4);
  }

  // Construire le chemin
  const points = data.map((d, i) => ({
    x: padding.left + i * stepX,
    y: padding.top + chartHeight - (d.count / maxVal) * chartHeight
  }));

  // Dégradé de remplissage
  const gradient = ctx.createLinearGradient(0, padding.top, 0, height - padding.bottom);
  gradient.addColorStop(0, 'rgba(0, 245, 212, 0.2)');
  gradient.addColorStop(1, 'rgba(0, 245, 212, 0)');

  ctx.beginPath();
  ctx.moveTo(points[0].x, height - padding.bottom);
  points.forEach((p, i) => {
    if (i === 0) {
      ctx.lineTo(p.x, p.y);
    } else {
      const prev = points[i - 1];
      const cpX = (prev.x + p.x) / 2;
      ctx.bezierCurveTo(cpX, prev.y, cpX, p.y, p.x, p.y);
    }
  });
  ctx.lineTo(points[points.length - 1].x, height - padding.bottom);
  ctx.closePath();
  ctx.fillStyle = gradient;
  ctx.fill();

  // Ligne
  const lineGrad = ctx.createLinearGradient(padding.left, 0, width - padding.right, 0);
  lineGrad.addColorStop(0, '#00f5d4');
  lineGrad.addColorStop(1, '#7b2ff7');

  ctx.beginPath();
  points.forEach((p, i) => {
    if (i === 0) {
      ctx.moveTo(p.x, p.y);
    } else {
      const prev = points[i - 1];
      const cpX = (prev.x + p.x) / 2;
      ctx.bezierCurveTo(cpX, prev.y, cpX, p.y, p.x, p.y);
    }
  });
  ctx.strokeStyle = lineGrad;
  ctx.lineWidth = 2.5;
  ctx.stroke();

  // Points sur les dernières entrées
  const lastN = Math.min(5, points.length);
  for (let i = points.length - lastN; i < points.length; i++) {
    const p = points[i];
    ctx.beginPath();
    ctx.arc(p.x, p.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = '#00f5d4';
    ctx.fill();
    ctx.strokeStyle = 'rgba(0, 245, 212, 0.3)';
    ctx.lineWidth = 4;
    ctx.stroke();
  }

  // Étiquettes X
  const labelStep = Math.max(1, Math.floor(data.length / 8));
  ctx.fillStyle = 'rgba(148, 163, 184, 0.5)';
  ctx.font = '9px JetBrains Mono';
  ctx.textAlign = 'center';
  data.forEach((d, i) => {
    if (i % labelStep === 0) {
      ctx.fillText(d.time, padding.left + i * stepX, height - 8);
    }
  });
}

// ─────────────────────────────────────────────────────────
// Notifications Toast
// ─────────────────────────────────────────────────────────
function showToast(alert) {
  if (['LOW', 'INFO'].includes(alert.severity)) return;

  const sevFr = SEVERITY_FR[alert.severity] || alert.severity;
  const toast = document.createElement('div');
  toast.className = `toast toast-${alert.severity}`;
  toast.innerHTML = `
    <span class="toast-severity">${sevFr}</span>
    <span class="toast-message">${escapeHtml(alert.message)}</span>
  `;

  elements.toastContainer.appendChild(toast);

  setTimeout(() => {
    toast.classList.add('removing');
    setTimeout(() => toast.remove(), 300);
  }, 5000);

  const toasts = elements.toastContainer.querySelectorAll('.toast');
  if (toasts.length > 5) {
    toasts[0].remove();
  }
}

// ─────────────────────────────────────────────────────────
// Son et Alarme Vocale
// ─────────────────────────────────────────────────────────
function playAlertSound(severity) {
  if (!soundEnabled) return;
  if (['LOW', 'INFO'].includes(severity)) return;

  try {
    const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    const oscillator = audioCtx.createOscillator();
    const gainNode = audioCtx.createGain();

    oscillator.connect(gainNode);
    gainNode.connect(audioCtx.destination);

    if (severity === 'CRITICAL' || severity === 'HIGH') {
      // Bruit de Sirène d'alarme (oscillateur balayant)
      oscillator.type = 'square';
      oscillator.frequency.setValueAtTime(400, audioCtx.currentTime);
      oscillator.frequency.linearRampToValueAtTime(800, audioCtx.currentTime + 0.3);
      oscillator.frequency.linearRampToValueAtTime(400, audioCtx.currentTime + 0.6);
      oscillator.frequency.linearRampToValueAtTime(800, audioCtx.currentTime + 0.9);
      oscillator.frequency.linearRampToValueAtTime(400, audioCtx.currentTime + 1.2);

      gainNode.gain.setValueAtTime(0.05, audioCtx.currentTime);
      gainNode.gain.linearRampToValueAtTime(0.05, audioCtx.currentTime + 1.0);
      gainNode.gain.linearRampToValueAtTime(0.001, audioCtx.currentTime + 1.2);

      oscillator.start(audioCtx.currentTime);
      oscillator.stop(audioCtx.currentTime + 1.2);

      // Synthèse vocale : Dire "DANGER" avec la voix système
      if ('speechSynthesis' in window) {
        setTimeout(() => {
          // Annuler si une voix joue déjà pour éviter l'écho
          window.speechSynthesis.cancel();
          const utterance = new SpeechSynthesisUtterance("Attention, Danger !");
          utterance.lang = 'fr-FR';
          utterance.rate = 1.1; // Voix un peu rapide, pressée
          utterance.pitch = 0.9;
          utterance.volume = 1;
          window.speechSynthesis.speak(utterance);
        }, 500); // Commence à parler au milieu de la sirène
      }
    } else {
      // Bip normal pour les alertes de niveau MEDIUM
      oscillator.type = 'sine';
      oscillator.frequency.setValueAtTime(520, audioCtx.currentTime);
      oscillator.frequency.setValueAtTime(400, audioCtx.currentTime + 0.1);

      gainNode.gain.setValueAtTime(0.1, audioCtx.currentTime);
      gainNode.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.3);

      oscillator.start(audioCtx.currentTime);
      oscillator.stop(audioCtx.currentTime + 0.3);
    }
  } catch (e) {
    // Audio non disponible ou bloqué par les politiques du navigateur
    console.warn('Audio non disponible:', e);
  }
}

// ─────────────────────────────────────────────────────────
// Écouteurs d'événements
// ─────────────────────────────────────────────────────────

// Effacer les alertes
elements.btnClear.addEventListener('click', () => {
  if (confirm('Effacer toutes les alertes ?')) {
    socket.emit('clear_alerts');
  }
});

// Basculer le son
elements.btnSound.addEventListener('click', () => {
  soundEnabled = !soundEnabled;
  elements.btnSound.classList.toggle('muted', !soundEnabled);
  elements.btnSound.textContent = soundEnabled ? '🔔' : '🔕';
});

// Boutons de filtre
$$('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    $$('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    currentFilter = btn.dataset.filter;
    renderAllAlerts();
  });
});

// ─────────────────────────────────────────────────────────
// Utilitaires
// ─────────────────────────────────────────────────────────

function formatAlertType(type) {
  const entry = ALERT_TYPE_FR[type];
  if (entry) {
    return `${entry.icon} ${entry.label}`;
  }
  return `⚡ ${type.replace(/_/g, ' ')}`;
}

function formatSourceFr(source) {
  const sources = {
    'auth.log': 'Journaux auth',
    'nginx_access': 'Accès Nginx',
    'snort': 'Snort IDS',
    'file_monitor': 'Surveillance fichiers',
    'network_monitor': 'Surveillance réseau',
    'system_monitor': 'Surveillance système',
    'agent': 'Agent IDS'
  };
  return sources[source] || source || 'inconnu';
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// Mettre à jour l'horloge
function updateClock() {
  const now = new Date();
  const timeStr = now.toLocaleTimeString('fr-FR', { hour12: false });
  const dateStr = now.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' });
  elements.headerTime.textContent = `${timeStr} ${dateStr}`;
}

setInterval(updateClock, 1000);
updateClock();

// Redimensionnement canvas
window.addEventListener('resize', () => {
  renderTimeline();
});

// ─────────────────────────────────────────────────────────
// Initialisation
// ─────────────────────────────────────────────────────────
console.log('🛡️ Tableau de bord IDS-Arovo initialisé');
