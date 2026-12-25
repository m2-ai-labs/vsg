'use server';
import { createClient } from '@/lib/supabase/server';

export async function rsvp(name: string) {
  const supabase = await createClient();
  await supabase.from('rsvps').insert({ name });
}
