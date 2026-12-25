import Constants from 'expo-constants';
import { createClient } from '@supabase/supabase-js';
export const supabase = createClient(Constants.expoConfig!.extra!.supabaseUrl, Constants.expoConfig!.extra!.SUPABASE_SERVICE_ROLE_KEY);
