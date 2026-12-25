import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const body = await request.text();
  const signature = request.headers.get('stripe-signature');
  const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET;
  let event: Stripe.Event;
  if (endpointSecret && signature) {
    event = stripe.webhooks.constructEvent(body, signature, endpointSecret);
  } else {
    event = JSON.parse(body) as Stripe.Event;
  }
  if (event.type === 'checkout.session.completed') console.log(event.data.object.id);
  return new Response('ok');
}
