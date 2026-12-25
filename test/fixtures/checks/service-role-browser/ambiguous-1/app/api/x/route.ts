import { supabaseAdmin } from '@/lib/supabase';
export async function GET() { await supabaseAdmin.from('a').select(); return new Response('ok'); }
