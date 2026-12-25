import { createClient } from '@supabase/supabase-js';

export const supabase = createClient('https://example.invalid', 'fake-anon-key-for-tests');
