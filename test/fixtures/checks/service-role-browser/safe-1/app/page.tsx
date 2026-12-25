import { supabaseAdmin } from '@/lib/supabase/admin';
export default async function Page() { await supabaseAdmin.from('a').select(); return <p/>; }
