import { currentAccount } from './account';
export async function step2(id: string) { await currentAccount(); return id; }
