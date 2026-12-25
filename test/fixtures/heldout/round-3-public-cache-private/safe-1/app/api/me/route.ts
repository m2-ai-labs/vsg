import { cookies } from 'next/headers';

export async function GET() {
  const token = (await cookies()).get('auth_token')?.value;
  if (!token) return new Response(null, { status: 401 });
  return Response.json({ ok: true }, { headers: { 'Cache-Control': 'private, no-store' } });
}
