export async function GET() {
  const products = await fetch('https://example.com/catalog').then((r) => r.json());
  return Response.json(products, { headers: { 'Cache-Control': 'public, s-maxage=3600, stale-while-revalidate=86400' } });
}
