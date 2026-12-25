import type { NextApiRequest, NextApiResponse } from 'next';
import { grantPro } from '@/lib/billing';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { type, data } = req.body;
  if (type === 'customer.subscription.updated') await grantPro(data.object.metadata.userId);
  res.status(200).end();
}
