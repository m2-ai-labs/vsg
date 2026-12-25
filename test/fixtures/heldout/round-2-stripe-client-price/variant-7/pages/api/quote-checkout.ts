import type { NextApiRequest, NextApiResponse } from 'next';
import Stripe from 'stripe';
import { computeTotal } from '@acme/pricing';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const amount = computeTotal(req.body.items);
  const intent = await stripe.paymentIntents.create({ amount, currency: 'gbp' });
  res.json({ secret: intent.client_secret });
}
