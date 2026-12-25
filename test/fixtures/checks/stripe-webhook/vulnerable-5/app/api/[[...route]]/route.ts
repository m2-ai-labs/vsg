import { Hono } from 'hono';
import { handle } from 'hono/vercel';
import { grantPro } from '@/lib/billing';

const app = new Hono().basePath('/api');
app.post('/stripe/webhook', async (c) => {
  const event = await c.req.json();
  if (event.type === 'checkout.session.completed') { await grantPro(event.data.object.client_reference_id); }
  return c.json({ ok: true });
});
export const POST = handle(app);
