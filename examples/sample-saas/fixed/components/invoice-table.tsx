import Link from 'next/link'
import { formatDate, formatMoney } from '@/lib/format'
import type { Invoice } from '@/lib/types'

export function InvoiceTable({ invoices }: { invoices: Invoice[] }) {
  if (invoices.length === 0) {
    return <p>No invoices yet.</p>
  }

  return (
    <table>
      <thead>
        <tr>
          <th>Number</th>
          <th>Client</th>
          <th>Amount</th>
          <th>Status</th>
          <th>Due</th>
        </tr>
      </thead>
      <tbody>
        {invoices.map((invoice) => (
          <tr key={invoice.id}>
            <td>
              <Link href={`/dashboard/invoices/${invoice.id}`}>{invoice.number}</Link>
            </td>
            <td>{invoice.client_name}</td>
            <td>{formatMoney(invoice.amount_cents, invoice.currency)}</td>
            <td>{invoice.status}</td>
            <td>{formatDate(invoice.due_date)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
