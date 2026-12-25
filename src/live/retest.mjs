// The command that checks a live finding again, written so that it works when it is copied. It repeats what this run was asked to do
// and points --compare at this run's output folder.

// PowerShell, cmd and POSIX shells all read a double-quoted argument as it stands, except where it holds a character one of them expands.
const quote = (value) => (/^[A-Za-z0-9_./\\:@=-]+$/.test(value) ? value : /[$`"!]/.test(value) ? `'${value.replace(/'/g, "''")}'` : `"${value}"`);

/** The "how to verify" of a live finding. The command ends the sentence, so that copying to the end of the line takes nothing else. */
export function retestSentence(ctx, lead = 'Deploy the change, then run') {
  const command = ctx.live?.retest?.(ctx.out) ?? 'vsg url <your site> --compare <the output folder of this run>';
  return { verify: `${lead} this command; a fixed finding is listed as fixed: ${command}` };
}

/**
 * run: { command: 'url' | 'release', urlText, shownUrl, repo (null when vsg url had none), flags }.
 * Returns (outDir) => the command line.
 */
export function retestCommand({ command, urlText, shownUrl, repo, flags = {} }) {
  // an address with a private part is written hidden, and a hidden address cannot be asked for: the builder fills it in
  const address = /\[(?:hidden|redacted)|=REDACTED/.test(shownUrl) ? '<the address you checked>' : quote(urlText);
  const words = command === 'url' ? ['vsg url', address, ...(repo ? ['--repo', quote(repo)] : [])] : ['vsg release', quote(repo), '--url', address];
  if (flags.active) words.push('--active');
  if (flags.resources) words.push('--resources', quote(flags.resources));
  if (flags.extended) words.push('--extended');
  if (flags['no-validate']) words.push('--no-validate');
  return (outDir) => [...words, '--compare', quote(outDir)].join(' ');
}
