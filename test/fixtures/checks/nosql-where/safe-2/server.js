const express = require('express');
const mongoSanitize = require('express-mongo-sanitize');
const { ObjectId } = require('mongodb');
const app = express();
app.use(express.json());
app.use(mongoSanitize());

app.post('/login', async (req, res) => {
  res.json(await req.app.locals.db.collection('users').findOne({ email: req.body.email, password: req.body.password }));
});

app.post('/search', async (req, res) => {
  res.json(await req.app.locals.db.collection('users').find(req.body).toArray());
});

app.get('/orders/:id', async (req, res) => {
  const db = req.app.locals.db;
  await db.collection('orders').findOne({ _id: new ObjectId(req.params.id), token: req.params.token });
  await db.collection('orders').find({ total: { $gt: Number(req.query.min) }, $where: `this.qty > ${parseInt(req.query.qty, 10)}` }).toArray();
  await db.collection('orders').find({ $where: 'this.total > this.paid' }).toArray();
  res.end();
});
