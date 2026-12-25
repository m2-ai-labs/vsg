import { processStripeEvent } from '@acme/billing';

export async function POST(req: Request) {
  const body = await req.text();
  const signature = req.headers.get('stripe-signature');
  await processStripeEvent(body, signature);
  return new Response('ok');
}
