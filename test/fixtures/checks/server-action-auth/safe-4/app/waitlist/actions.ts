'use server';
import { createClient } from '@/lib/supabase/server';

export async function joinWaitlist(formData: FormData) {
  const supabase = await createClient();
  await supabase.from('waitlist').insert({ email: String(formData.get('email')) });
}
