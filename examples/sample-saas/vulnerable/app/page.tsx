import Link from 'next/link'

export default function HomePage() {
  return (
    <main>
      <h1>Acme Invoices</h1>
      <p>Send invoices, track what is paid and keep your company details in one place.</p>
      <p>
        <Link href="/login">Sign in</Link> or <Link href="/pricing">see pricing</Link>.
      </p>
    </main>
  )
}
