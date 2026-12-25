export const publicConfig = {
  supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL!,
  supabaseAnonKey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
  stripeKey: process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!,
  passwordLogin: process.env.NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN === 'true',
  minPassword: Number(process.env.NEXT_PUBLIC_PASSWORD_MIN_LENGTH ?? 8),
  authUrl: process.env.NEXT_PUBLIC_AUTH_URL,
};
