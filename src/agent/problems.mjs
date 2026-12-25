// What a review file got wrong, said once per cause: one formatting mistake in forty entries is one thing to fix, not forty lines.

const EXAMPLES = 3;

/** Two problems have the same cause when only their names, paths, numbers and quoted words differ. */
const causeOf = (why) => String(why)
  .replace(/^finding \S+ was rejected: /, '')
  .replace(/^citation .*? was rejected: /, 'citation: ')
  .replace(/^test file: \S+ /, 'test file: ')
  .replace(/"[^"]*"/g, '""')
  .replace(/\(for example [^)]*\)|\(.*, line \d+\)/g, '')
  .replace(/missing: .*/, 'missing')
  .replace(/\S*\/\S+/g, '/')
  .replace(/\b(?:F\d+|VSG-[0-9a-f]+)\b/g, '#')
  .replace(/\d+/g, '#');

/** [{ at, why }] to [{ why, count, examples }], in the order the causes first appear. `why` is the first one, as it was said. */
export function groupProblems(problems) {
  const groups = new Map();
  for (const p of problems) {
    const key = causeOf(p.why);
    const g = groups.get(key) ?? { why: p.why, count: 0, examples: [] };
    groups.set(key, g);
    g.count++;
    if (p.at && g.examples.length < EXAMPLES && !g.examples.includes(p.at)) g.examples.push(p.at);
  }
  return [...groups.values()];
}

export function describeGroup({ why, count, examples }) {
  // a message about the file's shape already starts with the entry it is about
  const named = examples.length && why.startsWith(examples[0].split(' ')[0]);
  if (count === 1) return named || !examples.length ? why : `${examples[0]}: ${why}`;
  return `${why} (${count} times${examples.length ? `, for example ${examples.join('; ')}` : ''})`;
}
