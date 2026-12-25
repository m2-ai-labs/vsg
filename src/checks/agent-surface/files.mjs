// Which files a coding assistant obeys, which files run by themselves, and which define MCP servers. One documented list
// (the same list is in README.md), matched without regard to letter case: Windows and macOS disks ignore case, so an
// assistant loads "claude.md" exactly as it loads "CLAUDE.md".
import { isTestPath } from '../_lib/test-files.mjs';

/** Instruction file names, in any folder. */
export const INSTRUCTION_NAMES = [
  'claude.md', 'claude.local.md', 'agents.md', 'agents.override.md', 'agent.md', 'gemini.md', 'qwen.md', 'crush.md', 'skill.md',
  '.cursorrules', '.windsurfrules', '.clinerules', '.roorules', '.goosehints', '.augment-guidelines', 'copilot-instructions.md',
];
/** Assistant folders: every text file below one of them is read by an assistant, and every script below one of them can be run by it. */
export const ASSISTANT_FOLDERS = ['.claude', '.cursor', '.codex', '.windsurf', '.clinerules', '.gemini', '.roo', '.continue', '.kiro', '.junie', '.amazonq'];
/** Folders below .github that assistants read. */
export const GITHUB_FOLDERS = ['instructions', 'prompts', 'agents', 'chatmodes'];

export const base = (f) => f.slice(f.lastIndexOf('/') + 1);

const NAMES = new Set(INSTRUCTION_NAMES);
const IN_ASSISTANT = new RegExp(`(^|/)(${ASSISTANT_FOLDERS.map((f) => f.replace('.', '\\.')).join('|')})/`);
const IN_GITHUB = new RegExp(`(^|/)\\.github/(${GITHUB_FOLDERS.join('|')})/`);
const TEXT_FILE = /\.(md|mdc|mdx|markdown|txt)$/;
const SCRIPT_FILE = /\.(sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|rb)$/;
const CURSOR_OR_CLINE_RULES = /(^|\/)(\.cursor\/rules|\.clinerules|\.roo\/rules[^/]*)\//;

export function isInstructionFile(rel) {
  const f = rel.toLowerCase();
  const b = base(f);
  if (NAMES.has(b)) return true;
  if (/^\.aider.*\.(md|txt)$/.test(b) || /(^|\/)\.aider[^/]*\/.*\.(md|txt)$/.test(f)) return true;
  if (IN_GITHUB.test(f)) return TEXT_FILE.test(b);
  if (!IN_ASSISTANT.test(f)) return false;
  if (TEXT_FILE.test(b)) return true;
  return CURSOR_OR_CLINE_RULES.test(f) && !SCRIPT_FILE.test(b) && !/\.(json|jsonc|ya?ml|toml)$/.test(b);
}

/** A script that lives in an assistant folder: a hook script, a skill script. It is judged like a command the assistant runs. */
export const isAssistantScript = (rel) => { const f = rel.toLowerCase(); return IN_ASSISTANT.test(f) && SCRIPT_FILE.test(base(f)); };

const AUTO_RUN = [
  /(^|\/)\.vscode\/tasks\.json$/, /\.code-workspace$/, /(^|\/)\.devcontainer\.json$/, /(^|\/)\.devcontainer\/(.*\/)?[^/]+\.json$/,
  /(^|\/)\.claude\/(settings[^/]*|hooks[^/]*)\.json$/, /(^|\/)\.gemini\/settings\.json$/, /(^|\/)\.codex\/[^/]+\.(json|toml)$/,
  /(^|\/)\.cursor\/(?!rules\/)[^/]+\.json$/, /(^|\/)package\.json$/, /(^|\/)\.(husky|githooks)\/(?!_\/)[^/]+$/,
  /(^|\/)\.?lefthook(-local)?\.ya?ml$/, /(^|\/)\.pre-commit-config\.ya?ml$/,
];
export const isAutoRunFile = (rel) => { const f = rel.toLowerCase(); return AUTO_RUN.some((re) => re.test(f)); };

const MCP = /(^|\/)(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.roo\/mcp\.json|\.amazonq\/mcp\.json|\.kiro\/settings\/mcp\.json|opencode\.jsonc?|claude_desktop_config\.json|\.gemini\/settings\.json|\.codex\/config\.toml|\.claude\/settings[^/]*\.json)$/;
export const isMcpFile = (rel) => MCP.test(rel.toLowerCase());

export const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'poetry.lock', 'pipfile.lock', 'uv.lock', 'cargo.lock', 'go.sum', 'composer.lock', 'gemfile.lock']);
export const isLockfile = (rel) => LOCKFILES.has(base(rel).toLowerCase());

const CODE_FILE = /\.(js|jsx|ts|tsx|mjs|cjs|mts|cts|py|rb|go|rs|java|kt|cs|php|swift|c|h|cpp|sql|sh|bash|zsh|ps1|psm1|bat|cmd|vue|svelte|astro|html?|tf)$/;
const RUNS = /(^|\/)\.github\/(workflows|actions)\/|(^|\/)(dockerfile[^/]*|makefile|justfile|procfile|(docker-)?compose[^/]*\.ya?ml|action\.ya?ml)$/;

/**
 * How strictly hidden characters are read: "strict" (an assistant obeys it or it runs by itself), "code" (it runs),
 * "lockfile" (tag characters and direction overrides only) or "ordinary" (documentation, data, translation files).
 */
export function tierOf(rel) {
  const f = rel.toLowerCase();
  if (isLockfile(rel)) return 'lockfile';
  if (isInstructionFile(rel) || isMcpFile(rel) || (isAutoRunFile(rel) && base(f) !== 'package.json') || isAssistantScript(rel)) return 'strict';
  if (CODE_FILE.test(f) || RUNS.test(f) || base(f) === 'package.json') return 'code';
  return 'ordinary';
}

/** A sample kept for a test of this project: below a test folder and a fixtures folder. Reported, never blocking. */
export const isTestSample = (rel) => /(^|\/)(__fixtures__|fixtures|testdata)\//i.test(rel) && isTestPath(rel);
