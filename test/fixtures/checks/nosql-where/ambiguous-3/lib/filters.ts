export function buildFilter(input) {
  const filter: Record<string, unknown> = {};
  if (input.name) filter.name = input.name;
  return filter;
}
