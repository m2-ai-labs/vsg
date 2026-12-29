import Stripe from 'stripe';
import { priceItems, feeFor } from '../../../lib/money';
import { loadPlan, loadCatalog } from '../../../lib/store';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const { sellerId, draft } = await req.json();
  const plan = await loadPlan(sellerId);
  const total = priceItems(await loadCatalog(sellerId), draft.choices);
  const fee = feeFor(total, plan);
  const intent = await stripe.paymentIntents.create({ amount: total + fee, application_fee_amount: fee, currency: 'usd' });
  return Response.json(intent);
}
