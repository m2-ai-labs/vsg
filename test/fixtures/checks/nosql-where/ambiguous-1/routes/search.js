const router = require('express').Router();

router.post('/search', async (req, res) => {
  const items = req.app.locals.db.collection('items');
  res.json(await items.find({ category: req.body.category }).toArray());
});

module.exports = router;
