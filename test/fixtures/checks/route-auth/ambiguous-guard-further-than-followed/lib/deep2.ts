import { requireMember3 } from './deep3';
export async function requireMember2(id: string) { await requireMember3(id); }
