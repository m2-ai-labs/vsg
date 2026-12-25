'use client'

import { useParams } from 'next/navigation'
import { useEffect, useState } from 'react'
import { formatDate, formatMoney } from '@/lib/format'
import type { Invoice } from '@/lib/types'

export default function InvoicePage() {
  const { id } = useParams<{ id: string }>()
  const [invoice, setInvoice] = useState<Invoice | null>(null)
  const [missing, setMissing] = useState(false)

  useEffect(() => {
    async function load() {
      const response = await fetch(`/api/invoices/${encodeURIComponent(id)}`)
      if (!response.ok) {
        setMissing(true)
        return
      }
      setInvoice((await response.json()) as Invoice)
    }

    void load()
  }, [id])

  if (missing) return <p>Invoice not found.</p>
  if (!invoice) return <p>Loading...</p>

  return (
    <>
      <h1>Invoice {invoice.number}</h1>
      <p>
        {invoice.client_name} ({invoice.client_email})
      </p>
      <p>{formatMoney(invoice.amount_cents, invoice.currency)}</p>
      <p>
        {invoice.status}, due {formatDate(invoice.due_date)}
      </p>
    </>
  )
}
