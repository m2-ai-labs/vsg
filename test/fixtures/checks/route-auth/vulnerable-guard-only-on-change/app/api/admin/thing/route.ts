import { requireUser } from '../../../../lib/auth';
import { toResponse } from '../../../../lib/errors';
import { admin } from '../../../../lib/db';
export async function GET(req: Request) {
  try {
    await requireUser(req);
    await admin.from('audit').delete().neq('actor', '');
    return Response.json({});
  } catch (e) { return toResponse(e); }
}
