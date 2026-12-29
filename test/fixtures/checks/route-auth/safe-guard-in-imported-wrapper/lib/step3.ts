import { currentAccount } from './account';
export async function step3(id: string) { await currentAccount(); return id; }
