import { cookies } from 'next/headers';

export default async function Billing() {
  const session = (await cookies()).get('session')?.value;
  return <p>{session ? 'Your invoices' : 'Sign in'}</p>;
}
