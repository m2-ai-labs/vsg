import { stripe } from '../../lib/stripe';
import { markOrderPaid } from '../../lib/orders';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const { id } = req.body;
  const event = await stripe.events.retrieve(id);
  if (event.type === 'checkout.session.completed') {
    await markOrderPaid(event.data.object.metadata.orderId);
  }
  res.status(200).end();
}
