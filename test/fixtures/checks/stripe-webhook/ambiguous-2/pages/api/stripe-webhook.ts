import type { NextApiRequest, NextApiResponse } from 'next';
import { handleWebhook } from '@fixture/payments';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const signature = req.headers['stripe-signature'];
  await handleWebhook(req.body, signature);
  res.status(200).end();
}
