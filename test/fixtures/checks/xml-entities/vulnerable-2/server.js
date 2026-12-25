const express = require('express');
const { parseXmlString } = require('libxmljs');
const app = express();
const options = { dtdload: true };

app.post('/feed', express.text(), (req, res) => {
  const doc = parseXmlString(req.body, options);
  res.send(doc.toString());
});

app.post('/check', express.text(), (req, res) => {
  res.send(String(parseXmlString(req.body, { dtdvalid: true }).errors.length));
});
