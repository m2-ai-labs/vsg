import { cookies } from 'next/headers';

export async function GET() {
  const session = (await cookies()).get('session')?.value;
  if (!session) {
    return Response.json({ items: ['welcome'] }, { headers: { 'Cache-Control': 'public, s-maxage=300' } });
  }
  const res = await fetch('https://api.acme.io/feed', { headers: { authorization: session } });
  return Response.json(await res.json(), { headers: { 'Cache-Control': 'private, no-store' } });
}
