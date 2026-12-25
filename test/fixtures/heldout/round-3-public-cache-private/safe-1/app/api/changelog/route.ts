export async function GET() {
  return Response.json([{ v: '1.2.0' }], { headers: { 'Cache-Control': 'public, s-maxage=3600' } });
}
