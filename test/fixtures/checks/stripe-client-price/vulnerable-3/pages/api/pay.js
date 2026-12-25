import { charge } from '@/lib/charge';

export default async function handler(req, res) {
  await charge(req.query.amount);
  res.end();
}
