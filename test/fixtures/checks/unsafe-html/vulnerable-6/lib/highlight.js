export function markMatches(label, term) {
  if (!term) return label;
  return label.split(term).join(`<mark>${term}</mark>`);
}
