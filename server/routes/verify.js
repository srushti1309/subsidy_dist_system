const express = require('express');
const router  = express.Router();
const crypto  = require('crypto');
const mongoose = require('mongoose');

router.get('/:id', async (req, res) => {
  try {
    const Record = mongoose.models.Record || mongoose.model('Record');
    const User   = mongoose.models.User   || mongoose.model('User');

    const record = await Record.findById(req.params.id);
    if (!record) return res.status(404).json({ msg: 'Record not found' });

    // 1. Recompute and check hash
    const data = `${record.beneficiaryName}|${record.aadhaarEncrypted}|${record.bankEncrypted}|${record.subsidyAmount}|${record.subsidyType}`;
    const recomputed = crypto.createHash('sha256').update(data).digest('hex');
    const hashValid  = recomputed === record.hash;

    // 2. Verify RSA signature
    let sigValid = false;
    if (record.signature && record.signedBy) {
      const officer = await User.findOne({ name: record.signedBy, role: 'officer' });
      if (officer && officer.publicKey) {
        try {
          const verify = crypto.createVerify('SHA256');
          verify.update(record.hash);
          sigValid = verify.verify(officer.publicKey, record.signature, 'hex');
        } catch (e) {
          sigValid = false;
        }
      }
    }

    res.json({
      recordId:        record._id,
      beneficiaryName: record.beneficiaryName,
      subsidyAmount:   record.subsidyAmount,
      subsidyType:     record.subsidyType,
      status:          record.status,
      signedBy:        record.signedBy  || 'Not yet signed',
      signedAt:        record.signedAt  || null,
      hashIntegrity:   hashValid ? '✅ Hash matches — data is intact' : '❌ TAMPERED — hash mismatch detected!',
      signatureValid:  sigValid  ? '✅ Valid — officer signature verified' : record.signature ? '❌ Signature invalid' : '⏳ Not yet signed',
      storedHash:      record.hash,
      recomputedHash:  recomputed,
    });
  } catch (err) {
    console.error('VERIFY ERROR:', err);
    res.status(500).json({ msg: err.message });
  }
});

module.exports = router;