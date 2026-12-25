export async function POST(request: Request) {
  const { message, token } = await request.json();
  if (!token) return new Response('Complete the check', { status: 400 });
  await saveMessage(message);
  return Response.json({ ok: true });
}
async function saveMessage(message: string) { console.log(message); }
