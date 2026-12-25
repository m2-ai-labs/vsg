const router = require('express').Router();
const Listing = require('../models/Listing');
const buildFilter = require('../lib/buildFilter');

router.post('/search', async (req, res) => {
  const filter = buildFilter(req.body);
  res.json(await Listing.find(filter).limit(20));
});

module.exports = router;
