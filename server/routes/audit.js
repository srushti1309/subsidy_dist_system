const express = require('express');
const router  = express.Router();
const crypto  = require('crypto');
const mongoose = require('mongoose');
const authMiddleware = require('../middleware/auth');

// ── Audit Log Schema ──────────────────────────────────────
const AuditSchema = new mongoose.Schema({
  action:     { type: String, required: true },  // e.g. LOGIN, ADD_RECORD, SIGN, TAMPER_DETECTED
  userId:     { type: String },
  userName:   { type: String },
  userRole:   { type: String },
  details:    { type: String },
  recordId:   { type: String },
  ipAddress:  { type: String },
  hash:       { type: String },   // SHA-256 hash of this log entry
  prevHash:   { type: String },   // hash of previous log entry (chaining)
  timestamp:  { type: Date, default: Date.now },
});
const AuditLog = mongoose.models.AuditLog || mongoose.model('AuditLog', AuditSchema);

// Helper to create a chained log entry
async function createLog({ action, userId, userName, userRole, details, recordId, req }) {
  try {
    // Get last log entry for chaining
    const last = await AuditLog.findOne().sort({ timestamp: -1 });
    const prevHash = last ? last.hash : '0000000000000000000000000000000000000000000000000000000000000000';

    const timestamp = new Date();
    const ipAddress = req?.ip || 'unknown';

    // Compute hash of this entry (chained)
    const content = `${action}|${userName}|${userRole}|${details}|${timestamp.toISOString()}|${prevHash}`;
    const hash = crypto.createHash('sha256').update(content).digest('hex');

    const log = new AuditLog({ action, userId, userName, userRole, details, recordId, ipAddress, hash, prevHash, timestamp });
    await log.save();
    return log;
  } catch (err) {
    console.error('Audit log error:', err);
  }
}

// ── GET all logs (admin only) ─────────────────────────────
router.get('/', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin')
    return res.status(403).json({ msg: 'Admin only' });
  try {
    const logs = await AuditLog.find().sort({ timestamp: -1 }).limit(100);

    // Verify chain integrity
    const verified = logs.map((log, i) => {
      const content  = `${log.action}|${log.userName}|${log.userRole}|${log.details}|${log.timestamp.toISOString()}|${log.prevHash}`;
      const computed = crypto.createHash('sha256').update(content).digest('hex');
      return { ...log.toObject(), chainValid: computed === log.hash };
    });

    res.json(verified);
  } catch (err) {
    res.status(500).json({ msg: err.message });
  }
});

// ── POST a log entry (called internally) ─────────────────
router.post('/', authMiddleware, async (req, res) => {
  try {
    const { action, details, recordId } = req.body;
    const log = await createLog({
      action, details, recordId,
      userId:   req.user.id,
      userName: req.user.name,
      userRole: req.user.role,
      req
    });
    res.json({ msg: 'Logged', id: log._id });
  } catch (err) {
    res.status(500).json({ msg: err.message });
  }
});

module.exports = { router, createLog };