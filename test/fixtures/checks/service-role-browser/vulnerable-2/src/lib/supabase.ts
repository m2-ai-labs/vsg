import { createClient } from '@supabase/supabase-js';

export function db() {
  const key = process.env.SUPABASE_SERVICE_KEY ?? '';
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, key);
}
