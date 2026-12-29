export async function loadCatalog(sellerId: string) {
  const answer = await fetch(`${process.env.STORE_URL}/items/${sellerId}`);
  return answer.json();
}
export function priceItems(items: { id: string; cents: number }[], choices: string[]) {
  return items.filter((i) => choices.includes(i.id)).reduce((sum, i) => sum + i.cents, 0);
}
