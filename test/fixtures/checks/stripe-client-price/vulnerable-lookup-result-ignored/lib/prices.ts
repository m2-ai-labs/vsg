export function lookupPrice(id: string) { return { kind: id.startsWith("price_") ? "known" : "unknown" }; }
