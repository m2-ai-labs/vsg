import Link from 'next/link'

export default function PricingPage() {
  return (
    <main>
      <h1>Pricing</h1>
      <p>One plan: unlimited invoices, billed monthly.</p>
      <p>
        <Link href="/dashboard">Go to your dashboard to subscribe</Link>
      </p>
    </main>
  )
}
