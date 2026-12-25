export type Invoice = {
  id: string
  user_id: string
  number: string
  client_name: string
  client_email: string
  amount_cents: number
  currency: string
  status: 'draft' | 'sent' | 'paid'
  due_date: string
  created_at: string
}

export type Profile = {
  id: string
  company_name: string | null
  billing_email: string | null
  address: string | null
}
