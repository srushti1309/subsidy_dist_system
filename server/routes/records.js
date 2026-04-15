const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const mongoose = require('mongoose');
const authMiddleware = require('../middleware/auth');

// ── Schemas ──────────────────────────────────────────────
const RecordSchema = new mongoose.Schema({
  beneficiaryName:  { type: String, required: true },
  aadhaarEncrypted: { type: String, required: true },
  bankEncrypted:    { type: String, required: true },
  subsidyAmount:    { type: Number, required: true },
  subsidyType:      { type: String, required: true },
  status:           { type: String, default: 'pending' },
  hash:             { type: String },
  signature:        { type: String },
  signedBy:         { type: String },
  signedAt:         { type: Date },
  ivAadhaar:        { type: String },
  ivBank:           { type: String },
  createdAt:        { type: Date, default: Date.now },
});
const Record = mongoose.models.Record || mongoose.model('Record', RecordSchema);

// ── AES Helpers ───────────────────────────────────────────
const AES_KEY = crypto.scryptSync(process.env.JWT_SECRET, 'subsidysalt', 32);

function encrypt(text) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', AES_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return { encrypted: encrypted.toString('hex'), iv: iv.toString('hex') };
}

function decrypt(encryptedHex, ivHex) {
  try {
    const iv        = Buffer.from(ivHex, 'hex');
    const decipher  = crypto.createDecipheriv('aes-256-cbc', AES_KEY, iv);
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(encryptedHex, 'hex')),
      decipher.final()
    ]);
    return decrypted.toString('utf8');
  } catch { return 'Decryption error'; }
}

function computeHash(record) {
  const data = `${record.beneficiaryName}|${record.aadhaarEncrypted}|${record.bankEncrypted}|${record.subsidyAmount}|${record.subsidyType}`;
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ── CREATE record (Admin only) ────────────────────────────
router.post('/', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin')
    return res.status(403).json({ msg: 'Only admin can create records' });
  try {
    const { beneficiaryName, aadhaar, bank, subsidyAmount, subsidyType } = req.body;
    if (!beneficiaryName || !aadhaar || !bank || !subsidyAmount || !subsidyType)
      return res.status(400).json({ msg: 'All fields are required' });

    const aadhaarEnc = encrypt(aadhaar);
    const bankEnc    = encrypt(bank);

    const record = new Record({
      beneficiaryName,
      aadhaarEncrypted: aadhaarEnc.encrypted,
      bankEncrypted:    bankEnc.encrypted,
      ivAadhaar:        aadhaarEnc.iv,
      ivBank:           bankEnc.iv,
      subsidyAmount:    Number(subsidyAmount),
      subsidyType,
    });

    record.hash = computeHash(record);
    await record.save();
    res.json({ msg: 'Record created', id: record._id, hash: record.hash });
  } catch (err) {
    console.error('CREATE ERROR:', err);
    res.status(500).json({ msg: err.message });
  }
});

// ── GET all records ───────────────────────────────────────
router.get('/', authMiddleware, async (req, res) => {
  try {
    const rawRecords = await Record.find().sort({ createdAt: -1 });
    const records = rawRecords.map(r => {
      const obj        = r.toObject();
      const recomputed = computeHash(obj);
      const tampered   = recomputed !== obj.hash;

      let aadhaar = '••••••••••••';
      let bank    = '••••••••••••';
      if (req.user.role === 'admin' || req.user.role === 'officer') {
        aadhaar = decrypt(obj.aadhaarEncrypted, obj.ivAadhaar);
        bank    = decrypt(obj.bankEncrypted,    obj.ivBank);
      }
      return {
        _id: obj._id, beneficiaryName: obj.beneficiaryName,
        aadhaar, bank, subsidyAmount: obj.subsidyAmount,
        subsidyType: obj.subsidyType, status: obj.status,
        hash: obj.hash, signature: obj.signature,
        signedBy: obj.signedBy, signedAt: obj.signedAt,
        createdAt: obj.createdAt, tampered,
      };
    });
    res.json(records);
  } catch (err) {
    console.error('GET ERROR:', err);
    res.status(500).json({ msg: err.message });
  }
});

// ── SIGN a record (Officer only) ──────────────────────────
router.post('/:id/sign', authMiddleware, async (req, res) => {
  if (req.user.role !== 'officer')
    return res.status(403).json({ msg: 'Only officers can sign' });
  try {
    const User    = mongoose.model('User');
    const officer = await User.findById(req.user.id);
    if (!officer?.privateKey) return res.status(400).json({ msg: 'Officer has no RSA key. Re-register.' });

    const record = await Record.findById(req.params.id);
    if (!record) return res.status(404).json({ msg: 'Record not found' });
    if (record.status === 'approved') return res.status(400).json({ msg: 'Already signed' });

    const sign      = crypto.createSign('SHA256');
    sign.update(record.hash);
    const signature = sign.sign(officer.privateKey, 'hex');

    record.signature = signature;
    record.signedBy  = officer.name;
    record.signedAt  = new Date();
    record.status    = 'approved';
    await record.save();

    res.json({ msg: 'Record signed!', signature: signature.substring(0,40) + '...' });
  } catch (err) {
    console.error('SIGN ERROR:', err);
    res.status(500).json({ msg: err.message });
  }
});

// ── SIMULATE TAMPER (Admin demo) ──────────────────────────
router.post('/:id/tamper', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin')
    return res.status(403).json({ msg: 'Admin only' });
  try {
    const record = await Record.findById(req.params.id);
    if (!record) return res.status(404).json({ msg: 'Record not found' });

    // Corrupt the hash to simulate tampering
    const corruptedHash = 'TAMPERED' + record.hash.substring(8);
    record.hash = corruptedHash;
    await record.save();

    res.json({ msg: 'Tamper simulated — hash corrupted', corruptedHash });
  } catch (err) {
    res.status(500).json({ msg: err.message });
  }
});

// ── RESTORE record (recompute correct hash) ───────────────
router.post('/:id/restore', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin')
    return res.status(403).json({ msg: 'Admin only' });
  try {
    const record = await Record.findById(req.params.id);
    if (!record) return res.status(404).json({ msg: 'Record not found' });

    record.hash = computeHash(record);
    await record.save();

    res.json({ msg: 'Record restored — hash recomputed', hash: record.hash });
  } catch (err) {
    res.status(500).json({ msg: err.message });
  }
});

module.exports = router;