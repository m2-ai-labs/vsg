import { assertHuman } from '@acme/guard';

export async function POST(request: Request) {
  const { token } = await request.json();
  await assertHuman(token);
  return Response.json({ ok: true });
}
