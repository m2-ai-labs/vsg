const express = require('express');
const { MongoClient } = require('mongodb');
const app = express();
app.use(express.json());
const db = new MongoClient(process.env.MONGO_URL).db('shop');

app.post('/users/find', async (req, res) => {
  const user = await db.collection('users').findOne(req.body);
  res.json(user);
});

app.get('/products', async (req, res) => {
  res.json(await db.collection('products').find(req.query).toArray());
});

app.post('/reset', async (req, res) => {
  const resetToken = req.body.token;
  await db.collection('users').updateOne({ resetToken }, { $set: { password: String(req.body.password) } });
  res.json({ ok: true });
});

app.listen(3000);
