const express = require('express');
const app = express();

app.post('/webhook', express.json(), async (req, res) => {
  const event = req.body;
  if (event.type === 'checkout.session.completed') { /* grant */ }
  res.json({});
});

app.listen(3000);
