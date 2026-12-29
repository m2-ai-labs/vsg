import { step1 } from '../../../../../lib/step1';
import { admin } from '../../../../../lib/db';
export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await step1(params.id);
  await admin.from('things').delete().eq('id', params.id);
  return Response.json({ ok: true });
}
