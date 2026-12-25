import clientPromise from '../../lib/mongo';

export default async function handler(req, res) {
  const client = await clientPromise;
  const items = client.db().collection('items');
  if (req.method === 'DELETE') {
    await items.deleteMany(req.body.filter);
    return res.status(204).end();
  }
  const filter = { ...req.query };
  res.status(200).json(await items.find(filter).toArray());
}
