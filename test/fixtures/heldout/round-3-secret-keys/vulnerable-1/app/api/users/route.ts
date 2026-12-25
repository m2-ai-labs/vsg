import { admin } from '../../../lib/supabaseAdmin';

export async function GET() {
  const { data } = await admin.from('profiles').select('id').limit(10);
  return Response.json(data);
}
