import { requireMember } from './deep1';
export async function requireOrg(id: string) { await requireMember(id); }
