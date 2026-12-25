export async function readEvent(request: Request) {
  const body = await request.text();
  return JSON.parse(body);
}
