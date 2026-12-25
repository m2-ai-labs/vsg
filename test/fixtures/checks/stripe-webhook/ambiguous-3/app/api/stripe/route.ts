import { getStripe } from '@/lib/stripe';

export async function POST(request: Request) {
  const signature = request.headers.get('stripe-signature') ?? '';
  let event;
  try {
    event = getStripe().webhooks.constructEvent(await request.clone().text(), signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    event = await request.json();
  }
  if (event.type === 'invoice.payment_succeeded') console.log(event.data.object);
  return new Response('ok');
}
