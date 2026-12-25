import { cookies } from 'next/headers';

export async function GET() {
  const region = (await cookies()).get('region')?.value ?? 'us';
  const res = await fetch(`https://api.acme.io/catalog?region=${region}`);
  return Response.json(await res.json(), {
    headers: { 'Cache-Control': 'public, s-maxage=120' },
  });
}
