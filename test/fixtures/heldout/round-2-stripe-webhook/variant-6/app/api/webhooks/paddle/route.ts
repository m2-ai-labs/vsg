import { Paddle } from '@paddle/paddle-node-sdk';

const paddle = new Paddle(process.env.PADDLE_API_KEY!);

export async function POST(req: Request) {
  const signature = req.headers.get('paddle-signature') ?? '';
  const event = await paddle.webhooks.unmarshal(await req.text(), process.env.PADDLE_WEBHOOK_SECRET!, signature);
  if (event && String(event.eventType) === 'customer.created') console.log('new customer');
  return new Response('ok');
}
