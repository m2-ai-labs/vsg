const { Router } = require('express');
const Operator = require('../models/Operator');

const router = Router();

router.post('/unlock', async (req, res) => {
  const { username, code } = req.body;
  const operator = await Operator.findOne({ username, code });
  res.status(operator ? 200 : 401).json({ unlocked: Boolean(operator) });
});

module.exports = router;
