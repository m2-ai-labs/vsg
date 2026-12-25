"use client";

// PLANTED: the service-role key referenced in a client component (vsg-supabase-service-role-in-client).
import { createClient } from "@supabase/supabase-js";

const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export default function AdminPanel() {
  return <button onClick={() => admin.auth.admin.listUsers()}>List users</button>;
}
