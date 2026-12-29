import { withTiming, timed } from '../../../../lib/timing';
import { requireUser } from '../../../../lib/auth';
import { admin } from '../../../../lib/db';
export async function GET() {
  return withTiming(async () => {
    const user = await timed('auth', () => requireUser());
    await admin.from('audit').delete().eq('actor', user.id);
    return Response.json({});
  });
}
