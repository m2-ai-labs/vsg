export type Role = 'owner' | 'admin' | 'member'

export type Plan = 'free' | 'plus' | 'business'

export type Workspace = {
  id: string
  name: string
  plan: Plan
  ai_credits: number
}

export type Note = {
  id: string
  workspace_id: string
  author_id: string
  title: string
  body: string
  updated_at: string
}

export type Attachment = {
  id: string
  file_name: string
  size_bytes: number
}
