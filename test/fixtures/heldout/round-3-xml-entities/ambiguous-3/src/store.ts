import { Pool } from 'pg';

export const pool = new Pool();

export async function loadTemplate(tenantId: string): Promise<string> {
  const { rows } = await pool.query('select xsl from templates where tenant_id = $1', [tenantId]);
  return rows[0].xsl;
}
