import { stripe } from '../../../lib/stripe';

export async function POST(request: Request) {
  const { priceId, memberId } = await request.json();
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: priceId, quantity: 1 }],
    client_reference_id: memberId,
    success_url: 'https://plants.example.com/welcome',
  });
  return Response.json({ url: session.url });
}
