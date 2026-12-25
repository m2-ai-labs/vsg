const express = require('express');
const { MongoClient } = require('mongodb');

const app = express();
app.use(express.json());
const client = new MongoClient(process.env.MONGO_URL);

app.post('/recipes/browse', async (req, res) => {
  const { category } = req.body;
  const recipes = await client
    .db('kitchen')
    .collection('recipes')
    .find({ category, published: true })
    .toArray();
  res.json(recipes);
});

app.listen(3000);
