const router = require('express').Router();
const { DOMParser } = require('xmldom');

router.post('/acs', (req, res) => {
  const xml = Buffer.from(req.body.SAMLResponse, 'base64').toString('utf8');
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const issuer = doc.getElementsByTagName('Issuer')[0];
  res.send(issuer ? 'received' : 'missing issuer');
});

module.exports = router;
