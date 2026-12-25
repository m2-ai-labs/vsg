import { Hono } from 'hono';
import { handle } from 'hono/vercel';
import { readEvent } from '@/lib/events';
import { stripe } from '@/lib/stripe';

const app = new Hono().basePath('/api');

app.post('/stripe/webhook', async (c) => {
  const event = await readEvent(await c.req.text(), c.req.header('stripe-signature') ?? '');
  if (!event) return c.text('invalid', 400);
  if (event.type === 'checkout.session.completed') console.log(event.data.object.id);
  return c.text('ok');
});

app.post('/checkout', async (c) => {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: process.env.STRIPE_PRICE_ID!, quantity: 1 }],
    success_url: 'https://example.com/ok',
  });
  return c.json({ url: session.url });
});

export const POST = handle(app);
