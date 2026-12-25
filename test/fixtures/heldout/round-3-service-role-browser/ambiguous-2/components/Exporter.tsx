'use client';
import { createClient } from '@supabase/supabase-js';

export default function Exporter() {
  async function run() {
    if (typeof window === 'undefined') {
      const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
      await db.from('rows').select('*');
    }
  }
  return <button onClick={run}>Export</button>;
}
