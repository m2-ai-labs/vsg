import { Hono } from 'hono';
import { cors } from 'hono/cors';

const app = new Hono();
app.use('/public/*', cors({ origin: '*' }));
app.get('/public/rates', (c) => c.json({ usd: 1 }));
export default app;
