import { step2 } from './step2';
export async function step1(id: string) { await step2(id); return id; }
