import { createClient } from "@supabase/supabase-js";

// ruleid: vsg-supabase-service-role-public-env
const a = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);

// ruleid: vsg-supabase-service-role-public-env
const b = createClient("https://example.supabase.co", process.env.EXPO_PUBLIC_SERVICE_ROLE_KEY ?? "");

// ruleid: vsg-supabase-service-role-public-env
const c = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;

// ok: vsg-supabase-service-role-public-env
const server = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

// ok: vsg-supabase-service-role-public-env
const anon = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

// ok: vsg-supabase-service-role-public-env
const expoAnon = process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY;
