import { db } from '@/lib/mongo';

export async function GET(request: Request) {
  const token = new URL(request.url).searchParams.get('token');
  if (!token) return new Response('Missing token', { status: 400 });

  const result = await db
    .collection('subscribers')
    .findOneAndUpdate({ token }, { $set: { confirmed: true } });

  return new Response(result ? 'Confirmed' : 'Unknown link');
}
