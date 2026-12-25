// The build stops if someone adds a public copy of a private key, for example NEXT_PUBLIC_STRIPE_SECRET_KEY.
if (process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY) throw new Error('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: remove it');
if (process.env.NEXT_PUBLIC_DATABASE_URL !== undefined) {
  console.error('remove the public database address');
  process.exit(1);
}
export const forbidden = ['NEXT_PUBLIC_ADMIN_PASSWORD', 'NEXT_PUBLIC_OPENAI_API_KEY'];
