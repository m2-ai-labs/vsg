import { Text } from 'react-native';
import { supabase } from '../lib/supabase';
export default function Home() { supabase.from('a').select(); return <Text>Hi</Text>; }
