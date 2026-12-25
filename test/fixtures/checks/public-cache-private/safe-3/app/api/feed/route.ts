import { auth } from '../../../auth';

export async function GET() {
  const session = await auth();
  if (!session) {
    return Response.json({ items: [] }, { headers: { 'Cache-Control': 'public, s-maxage=120' } });
  }
  return Response.json({ items: [session.user] }, { headers: { 'Cache-Control': 'private, max-age=0, stale-while-revalidate=30' } });
}
