import { redirect } from 'next/navigation';
import { serverClient } from './supabase';

export async function loadViewer() {
  const supabase = await serverClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) redirect('/sign-in');
  return data.user;
}
