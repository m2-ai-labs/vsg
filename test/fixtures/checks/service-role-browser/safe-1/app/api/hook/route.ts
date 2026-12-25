import { supabaseAdmin } from '@/lib/supabase/admin';
export async function POST() { await supabaseAdmin.from('a').insert({}); return new Response('ok'); }
