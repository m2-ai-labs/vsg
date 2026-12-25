import { Hono } from 'hono';
import { cors } from 'hono/cors';

const pattern = new RegExp(process.env.CORS_ORIGIN_PATTERN);
const app = new Hono();

app.use('/api/*', cors({
  origin: (origin) => (pattern.test(origin) ? origin : null),
  credentials: true,
}));

export default app;
