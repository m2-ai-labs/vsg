"use client";

import { createClient } from "@supabase/supabase-js";

// ruleid: vsg-supabase-service-role-in-client
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

// ruleid: vsg-supabase-service-role-in-client
const admin2 = createClient("https://example.supabase.co", process.env["SUPABASE_SERVICE_ROLE_KEY"]);

// ok: vsg-supabase-service-role-in-client
const browser = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

// ok: vsg-supabase-service-role-in-client
const mode = process.env.NODE_ENV;

export default function Dashboard() {
  // The word "role" on its own is not the service-role key.
  // ok: vsg-supabase-service-role-in-client
  const role = process.env.NEXT_PUBLIC_DEFAULT_ROLE;
  return <div>{role}</div>;
}
