import Stripe from 'stripe';
import { loadCatalog, priceItems } from '../../../lib/catalog';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const { sellerId, draft } = await req.json();
  const items = await loadCatalog(sellerId);
  const intent = await stripe.paymentIntents.create({ amount: priceItems(items, draft.choices), currency: 'usd' });
  return Response.json(intent);
}
