import { readBearer, recordResult } from '../../../../lib/session';
import { toResponse } from '../../../../lib/errors';
export async function POST(req: Request) {
  try {
    const token = readBearer(req.headers);
    const fields = await req.json();
    await recordResult({ token, ...fields });
    return Response.json({ ok: true });
  } catch (e) { return toResponse(e); }
}
