import { createClient } from '@supabase/supabase-js';
export const admin = createClient(process.env.SUPABASE_URL!, '@@SERVICE_ROLE_JWT_1@@');
