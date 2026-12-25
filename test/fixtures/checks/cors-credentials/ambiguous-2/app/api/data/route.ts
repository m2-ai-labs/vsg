export async function GET(request: Request) {
  const res = Response.json({ ok: true });
  res.headers.set('Access-Control-Allow-Origin', request.headers.get('origin')!);
  return res;
}
