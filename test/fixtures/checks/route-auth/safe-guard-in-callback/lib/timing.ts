export async function withTiming<T>(fn: () => Promise<T>) { const t = Date.now(); try { return await fn(); } finally { console.log(Date.now() - t); } }
export async function timed<T>(name: string, fn: () => Promise<T>) { const t = Date.now(); const out = await fn(); console.log(name, Date.now() - t); return out; }
