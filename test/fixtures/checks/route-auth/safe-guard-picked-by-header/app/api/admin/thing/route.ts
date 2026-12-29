import { requireWriter } from '../../../../lib/writer';
import { toResponse } from '../../../../lib/errors';
import { admin } from '../../../../lib/db';
export async function PUT(req: Request, { params }: { params: { id: string } }) {
  try {
    await requireWriter(req, params.id);
    await admin.from('projects').update(await req.json()).eq('id', params.id);
    return Response.json({ ok: true });
  } catch (e) { return toResponse(e); }
}
