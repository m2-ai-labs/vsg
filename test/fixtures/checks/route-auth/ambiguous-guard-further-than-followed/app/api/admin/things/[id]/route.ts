import { requireOrg } from '../../../../../lib/guard';
import { admin } from '../../../../../lib/db';
export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await requireOrg(params.id);
  await admin.from('things').delete().eq('id', params.id);
  return Response.json({ ok: true });
}
