import type { NextApiRequest, NextApiResponse } from 'next';
import { buffer } from 'micro';
import { verifyStripeEvent } from '@/lib/verify';

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const raw = await buffer(req);
  try {
    const event = await verifyStripeEvent(raw, req.headers['stripe-signature'] as string);
    if (event.type === 'payment_intent.succeeded') console.log(event.data.object);
  } catch {
    return res.status(400).end();
  }
  return res.status(200).end();
}
