import { supabaseAdmin } from '@/lib/supabase';

export async function GET() {
  const { count } = await supabaseAdmin.from('events').select('*', { count: 'exact', head: true });
  return Response.json({ count });
}
