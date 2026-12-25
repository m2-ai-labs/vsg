const express = require('express');
const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.static('public'));

app.post('/signup', async (req, res) => {
  const params = new URLSearchParams({
    secret: process.env.RECAPTCHA_SECRET,
    response: req.body['g-recaptcha-response'],
  });
  const r = await fetch('https://www.google.com/recaptcha/api/siteverify', { method: 'POST', body: params });
  const result = await r.json();
  console.log('captcha success:', result.success);
  await saveSubscriber(req.body.email);
  res.redirect('/thanks.html');
});

async function saveSubscriber(email) {}

app.listen(3000);
