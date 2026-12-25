import type { NextApiRequest, NextApiResponse } from 'next';
import type Stripe from 'stripe';
import { buffer } from 'micro';

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const raw = await buffer(req);
  const signature = req.headers['stripe-signature'];
  if (!signature) return res.status(400).end();
  const event = JSON.parse(raw.toString()) as Stripe.Event;
  switch (event.type) {
    case 'invoice.paid':
      console.log('paid', event.data.object.id);
      break;
  }
  return res.status(200).json({ received: true });
}
