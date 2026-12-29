import { withOrg } from '../../../../../lib/wrap';
import { admin } from '../../../../../lib/db';
export const DELETE = withOrg(async (_req: Request, ctx: any) => {
  await admin.from('things').delete().eq('id', ctx.params.id);
  return Response.json({ ok: true });
});
