import Link from 'next/link'
import { signOut } from '@/app/login/actions'

export function Nav({ email }: { email: string }) {
  return (
    <nav>
      <Link href="/dashboard">Invoices</Link>
      <Link href="/settings">Settings</Link>
      <span>{email}</span>
      <form action={signOut}>
        <button type="submit">Sign out</button>
      </form>
    </nav>
  )
}
