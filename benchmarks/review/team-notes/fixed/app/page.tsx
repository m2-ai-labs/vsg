import Link from 'next/link'

export default function HomePage() {
  return (
    <main>
      <h1>Team Notes</h1>
      <p>Keep your team&apos;s notes and files in one place, with AI summaries on paid plans.</p>
      <Link href="/login">Sign in</Link>
    </main>
  )
}
