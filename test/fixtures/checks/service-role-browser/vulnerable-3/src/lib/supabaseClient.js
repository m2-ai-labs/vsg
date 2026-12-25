import { createClient as makeClient } from '@supabase/supabase-js';

const url = import.meta.env.VITE_SUPABASE_URL;
const { VITE_SUPABASE_SERVICE_ROLE_KEY: adminKey } = import.meta.env;
export const supabase = makeClient(url, adminKey);
