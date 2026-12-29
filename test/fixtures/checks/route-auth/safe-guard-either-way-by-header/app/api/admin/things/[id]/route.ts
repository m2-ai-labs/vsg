import { actor } from '../../../../../lib/either';
import { admin } from '../../../../../lib/db';
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  await actor(req, params.id);
  await admin.from('things').delete().eq('id', params.id);
  return Response.json({ ok: true });
}
