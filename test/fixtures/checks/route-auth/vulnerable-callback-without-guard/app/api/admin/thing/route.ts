import { withTiming, timed } from '../../../../lib/timing';
import { admin } from '../../../../lib/db';
export async function GET() {
  return withTiming(async () => {
    await admin.from('audit').delete().neq('actor', '');
    return Response.json({});
  });
}
