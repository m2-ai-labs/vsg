import { Hono } from 'hono';
import { cors } from 'hono/cors';

const app = new Hono();
const ALLOWED = /example\.com$/;
app.use('/api/*', cors({ origin: (origin) => (ALLOWED.test(origin) ? origin : ''), credentials: true }));
export default app;
