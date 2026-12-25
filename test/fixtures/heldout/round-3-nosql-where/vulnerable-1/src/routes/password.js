const router = require('express').Router();
const bcrypt = require('bcryptjs');
const Account = require('../models/Account');

router.post('/reset', async (req, res) => {
  const { resetToken, newPassword } = req.body;
  if (!resetToken || !newPassword) {
    return res.status(400).json({ error: 'Missing fields' });
  }

  const account = await Account.findOne({
    resetToken,
    resetExpiresAt: { $gt: new Date() },
  });
  if (!account) return res.status(400).json({ error: 'Link expired' });

  account.passwordHash = await bcrypt.hash(newPassword, 12);
  account.resetToken = undefined;
  await account.save();
  res.json({ ok: true });
});

module.exports = router;
