'use server';
import { createClient } from '@supabase/supabase-js';
export async function removeUser(id: string) {
  const client = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await client.auth.admin.deleteUser(id);
}
