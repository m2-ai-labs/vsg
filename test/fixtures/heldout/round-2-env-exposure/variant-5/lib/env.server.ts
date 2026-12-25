// Never define NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: it would ship to the browser.
export const forbiddenPublicNames = ['NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', 'NEXT_PUBLIC_DATABASE_URL'];

if (process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY) {
  throw new Error('Remove the public service role variable and rotate the key.');
}

export const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY!;
