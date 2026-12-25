'use server';
import { createClient } from '@/lib/supabase/server';

export async function requestReset(email: string) {
  const supabase = await createClient();
  await supabase.auth.resetPasswordForEmail(email);
  await supabase.auth.signInWithOtp({ email });
}
