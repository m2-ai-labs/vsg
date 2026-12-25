'use client';
import { createClient } from '@supabase/supabase-js';
import { useEffect, useState } from 'react';

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);

export default function Admin() {
  const [users, setUsers] = useState<any[]>([]);
  useEffect(() => { supabase.from('profiles').select('*').then(({ data }) => setUsers(data ?? [])); }, []);
  return <ul>{users.map((u) => <li key={u.id}>{u.email}</li>)}</ul>;
}
