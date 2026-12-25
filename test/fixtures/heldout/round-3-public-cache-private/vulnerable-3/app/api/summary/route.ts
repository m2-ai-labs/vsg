import { cookies } from 'next/headers';

export const revalidate = 300;

export async function GET() {
  const jar = await cookies();
  const sessionId = jar.get('session_id')?.value;
  const res = await fetch(`https://api.acme.io/summary?sid=${sessionId}`);
  return Response.json(await res.json());
}
