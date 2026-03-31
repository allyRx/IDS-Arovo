/**
 * IDS-Arovo: Real-time Dashboard Server
 * ======================================
 * Express + Socket.IO backend that receives alerts from the IDS agent
 * and broadcasts them to connected dashboard clients in real-time.
 */

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

// ─────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
const HOST = '0.0.0.0';

// ─────────────────────────────────────────────────────────
// Middleware
// ─────────────────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─────────────────────────────────────────────────────────
// In-memory alert storage
// ─────────────────────────────────────────────────────────
const MAX_ALERTS = 1000;
let alerts = [];
let stats = {
  total: 0,
  bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
  byType: {},
  bySource: {},
  timeline: [],
  topAttackers: {}
};

function addAlert(alert) {
  // Add unique ID
  alert.id = `alert_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;

  // Add to alerts array
  alerts.unshift(alert);
  if (alerts.length > MAX_ALERTS) {
    alerts = alerts.slice(0, MAX_ALERTS);
  }

  // Update stats
  stats.total++;
  stats.bySeverity[alert.severity] = (stats.bySeverity[alert.severity] || 0) + 1;
  stats.byType[alert.type] = (stats.byType[alert.type] || 0) + 1;
  stats.bySource[alert.source] = (stats.bySource[alert.source] || 0) + 1;

  // Track attackers
  const ip = alert.details?.source_ip;
  if (ip) {
    stats.topAttackers[ip] = (stats.topAttackers[ip] || 0) + 1;
  }

  // Timeline (last 60 entries, one per ~5 seconds)
  const now = new Date();
  const timeKey = `${now.getHours()}:${String(now.getMinutes()).padStart(2, '0')}:${String(Math.floor(now.getSeconds() / 5) * 5).padStart(2, '0')}`;
  const lastEntry = stats.timeline[stats.timeline.length - 1];
  if (lastEntry && lastEntry.time === timeKey) {
    lastEntry.count++;
  } else {
    stats.timeline.push({ time: timeKey, count: 1 });
    if (stats.timeline.length > 60) {
      stats.timeline.shift();
    }
  }

  return alert;
}

// ─────────────────────────────────────────────────────────
// API Routes
// ─────────────────────────────────────────────────────────

// Receive alert from IDS agent
app.post('/api/alerts', (req, res) => {
  const alert = addAlert(req.body);
  
  // Broadcast to all connected dashboard clients
  io.emit('new_alert', alert);
  io.emit('stats_update', stats);

  console.log(`[${alert.severity}] ${alert.type}: ${alert.message}`);
  res.json({ status: 'ok', id: alert.id });
});

// Get all alerts
app.get('/api/alerts', (req, res) => {
  const { severity, type, limit = 100, offset = 0 } = req.query;
  let filtered = [...alerts];

  if (severity) {
    filtered = filtered.filter(a => a.severity === severity.toUpperCase());
  }
  if (type) {
    filtered = filtered.filter(a => a.type === type.toUpperCase());
  }

  res.json({
    total: filtered.length,
    alerts: filtered.slice(Number(offset), Number(offset) + Number(limit))
  });
});

// Get stats
app.get('/api/stats', (req, res) => {
  res.json(stats);
});

// Clear alerts
app.delete('/api/alerts', (req, res) => {
  alerts = [];
  stats = {
    total: 0,
    bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    byType: {},
    bySource: {},
    timeline: [],
    topAttackers: {}
  };
  io.emit('alerts_cleared');
  io.emit('stats_update', stats);
  res.json({ status: 'cleared' });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({
    status: 'online',
    uptime: process.uptime(),
    alerts_count: alerts.length,
    connected_clients: io.engine.clientsCount
  });
});

// ─────────────────────────────────────────────────────────
// Socket.IO Events
// ─────────────────────────────────────────────────────────
io.on('connection', (socket) => {
  console.log(`📡 Dashboard client connected: ${socket.id}`);

  // Send current state to new client
  socket.emit('init', {
    alerts: alerts.slice(0, 100),
    stats: stats
  });

  socket.on('disconnect', () => {
    console.log(`📡 Dashboard client disconnected: ${socket.id}`);
  });

  // Client requests to clear alerts
  socket.on('clear_alerts', () => {
    alerts = [];
    stats = {
      total: 0,
      bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      byType: {},
      bySource: {},
      timeline: [],
      topAttackers: {}
    };
    io.emit('alerts_cleared');
    io.emit('stats_update', stats);
  });
});

// ─────────────────────────────────────────────────────────
// Start Server
// ─────────────────────────────────────────────────────────
server.listen(PORT, HOST, () => {
  console.log('');
  console.log('╔════════════════════════════════════════════╗');
  console.log('║   🛡️  IDS-Arovo Dashboard Server          ║');
  console.log('╠════════════════════════════════════════════╣');
  console.log(`║   Dashboard: http://localhost:${PORT}        ║`);
  console.log(`║   API:       http://localhost:${PORT}/api     ║`);
  console.log('║   Status:    ONLINE ✅                     ║');
  console.log('╚════════════════════════════════════════════╝');
  console.log('');
});
