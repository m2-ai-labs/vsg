export const CACHE_HEADERS = { 'Cache-Control': 'public, max-age=300' };

export function ok(data: unknown) {
  return new Response(JSON.stringify(data), { headers: CACHE_HEADERS });
}
