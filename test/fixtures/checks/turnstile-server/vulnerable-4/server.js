const express = require('express');
const app = express();
app.post('/subscribe', express.urlencoded(), (req, res) => {
  console.log(req.body.email);
  res.send('Thanks');
});
