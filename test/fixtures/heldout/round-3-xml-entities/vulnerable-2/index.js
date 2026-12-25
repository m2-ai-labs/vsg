const express = require('express');
const { readManifest } = require('./lib/manifest-reader');

const app = express();
app.use(express.text({ type: 'application/xml' }));

app.post('/manifest', (req, res) => {
  res.json(readManifest(req.body));
});

app.listen(8080);
