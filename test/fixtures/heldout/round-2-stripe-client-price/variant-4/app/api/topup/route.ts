import { z } from 'zod';
import { stripe } from '@/lib/stripe';

const Body = z.object({ pack: z.enum(['small', 'large']) });

export async function POST(req: Request) {
  const { pack } = Body.parse(await req.json());
  let amount: number;
  switch (pack) {
    case 'small':
      amount = 500;
      break;
    default:
      amount = 2000;
  }
  const intent = await stripe.paymentIntents.create({ amount, currency: 'usd' });
  return Response.json({ secret: intent.client_secret });
}
