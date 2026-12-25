import { assertHuman } from '../../../lib/server/human';

export async function POST(req: Request) {
  const { token } = await req.json();
  await assertHuman(token);
  return Response.json({ ok: true });
}
