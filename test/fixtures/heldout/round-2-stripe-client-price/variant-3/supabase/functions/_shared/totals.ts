export function computeTotal(items: { price: number; qty: number }[]) {
  return items.reduce((sum, item) => sum + item.price * item.qty, 0);
}
