import { z } from 'zod'

export const workspaceNameSchema = z.string().trim().min(1).max(80)

export const noteSchema = z.object({
  title: z.string().trim().min(1).max(200),
  body: z.string().max(20000),
})

export const inviteSchema = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email()),
  role: z.enum(['admin', 'member']),
})

export const roleSchema = z.enum(['admin', 'member'])
