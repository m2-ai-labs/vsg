import { createClient } from '@supabase/supabase-js';

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

export const upcomingBookings = async (memberId: string) =>
  supabase.from('bookings').select('id, starts_at').eq('member_id', memberId);
