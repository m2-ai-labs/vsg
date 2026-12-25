import { loadViewer } from '@/lib/generated/viewer';

export async function GET(request: Request) {
  const viewer = await loadViewer(request);
  return Response.json({ viewer }, { headers: { 'Cache-Control': 'public, s-maxage=30' } });
}
