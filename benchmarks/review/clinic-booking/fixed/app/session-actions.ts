'use server';

import { redirect } from 'next/navigation';
import { requireUser } from '@/lib/auth';
import { createClient } from '@/lib/supabase/server';

export async function signOut() {
  await requireUser();
  const supabase = await createClient();
  await supabase.auth.signOut();
  redirect('/login');
}
