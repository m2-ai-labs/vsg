const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();

app.post('/pay', express.json(), async (req, res) => {
  await stripe.charges.create({ amount: req.body.amount, currency: 'usd', source: 'tok_visa' });
  res.end();
});
