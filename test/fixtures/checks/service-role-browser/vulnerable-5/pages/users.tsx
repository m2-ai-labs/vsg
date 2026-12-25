import { useEffect } from 'react';
import { supabaseAdmin } from '../lib/admin';
export default function Users() {
  useEffect(() => { supabaseAdmin.auth.admin.listUsers(); }, []);
  return <p>Users</p>;
}
