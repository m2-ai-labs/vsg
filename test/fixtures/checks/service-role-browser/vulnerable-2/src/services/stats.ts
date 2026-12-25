import { db } from '@/lib/supabase';
export async function loadStats() { const { count } = await db().from('orders').select('*', { count: 'exact' }); return count ?? 0; }
