import { verifyStripe } from './verify';

export async function readEvent(req: Request) {
  const body = await req.text();
  return verifyStripe(body, req.headers.get('stripe-signature')!);
}
