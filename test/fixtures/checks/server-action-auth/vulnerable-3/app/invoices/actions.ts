'use server';
import { sql } from '@vercel/postgres';

export async function deleteInvoice(id: string) {
  await sql`DELETE FROM invoices WHERE id = ${id}`;
}
