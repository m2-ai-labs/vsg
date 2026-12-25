import { auth } from '@clerk/nextjs/server';

export async function GET() {
  const { userId } = await auth();
  if (!userId) return new Response('no', { status: 401 });
  return Response.json({ userId }, { headers: { 'Cache-Control': 'private, no-store' } });
}
