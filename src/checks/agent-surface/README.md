# agent-surface

Looks for things in your project that could hijack your AI coding assistant or run code on your computer without asking.

## What it finds

- Instruction files that tell an assistant to download or decode something and run it (in one command, in two steps, or through another program), to read a credential file, or to send keys, tokens or secrets to a place outside the project. A prohibition ("never run ..."), a description of your product and a quoted example in a security note do not block.
- Instruction files with instructions a reader does not see: in an HTML comment, or in markup that hides text.
- Settings, hooks, scripts and MCP server start commands (MCP servers are add-on programs that give an assistant extra tools) that download and run, decode and run, or read credentials and send them away. Project scripts and `package.json` scripts that they call are read too.
- MCP servers started without a fixed version (a note), or reached over unencrypted `http://` or `ws://` on another computer.
- Invisible characters that hide something: tag characters, controls that reorder text, and runs of invisible characters that can carry a message. Ordinary writing is not reported: emoji, the joiners that Persian, Arabic, Indic and other scripts need, kanji variants, and direction marks around right-to-left text. In a file an assistant obeys or a file that runs, hidden content blocks and a single stray invisible character is a note. In other documentation and data files nothing here blocks.
- Instruction files read, in any folder and in any letter case: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `AGENT.md`, `GEMINI.md`, `QWEN.md`, `CRUSH.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.goosehints`, `.augment-guidelines`, `copilot-instructions.md` and `.aider*` text files.
- Folders whose text files are read as instructions and whose scripts are read: `.claude/` (commands, agents, skills, rules), `.cursor/`, `.codex/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.roo/`, `.continue/`, `.kiro/`, `.junie/`, `.amazonq/`, and `.github/instructions`, `.github/prompts`, `.github/agents`, `.github/chatmodes`.
- Files an instruction file pulls in, three levels deep: `@path` imports, `read:` entries of `.aider.conf.yml`, and links or file names in a sentence that says to read, follow or run them.
- Settings read because they run by themselves: `.claude/settings*.json`, `.claude/hooks*.json`, `.gemini/settings.json`, `.codex/` settings, `.cursor/*.json`, `.vscode/tasks.json` and `.code-workspace` (folder-open tasks), devcontainer files, `package.json` install scripts and `simple-git-hooks`, `.husky/`, `.githooks/`, `lefthook.yml` and `.pre-commit-config.yaml`.
- MCP server files read: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.roo/mcp.json`, `.amazonq/mcp.json`, `.kiro/settings/mcp.json`, `opencode.json`, `claude_desktop_config.json`, and the MCP entries of Claude, Gemini and Codex settings.

## When it runs

Every level from Quick up, on any project. Needs no extra tool and does not use the network. It asks git which files are tracked, when git is there. Nothing in your project is run.

## Could not verify

- A file that steers an assistant or runs by itself and cannot be read properly: it is over 10 MB, holds NUL bytes, is not UTF-8 or UTF-16, or is a settings file with a syntax error. The check is then marked degraded and names the file. What can be read is still judged.
- A finding in a sample kept below a test folder's `fixtures`, `__fixtures__` or `testdata` folder is listed and does not block.

## Retest

A file is called safe only when VSG found nothing and nothing in it is beyond what VSG reads. A file that runs an unfamiliar program, or still mentions a download or a credential together with a web address, is not called safe, so a retest says "cannot verify" instead of "fixed".

## Limits

- It matches command and wording patterns. A harmful instruction written in ordinary words, in another language or in unusual wording can get past it, and unusual wording can also make a harmless sentence look like an instruction.
- An official one-line installer (`curl ... | bash`) in an instruction file or a setup step is a download that runs, so it blocks. Accept it with a reason if you trust the source.
- An instruction to run a package (`npx name@latest`) is not reported. In a hook it is a note.
- A key sent in a request header to a named web address is treated as signing in to that service, whoever owns the address.
- A sentence that sends something somewhere without the words "to", "into", "at" or "onto" can be missed.
- Scripts are followed only when a command names them as a file or a `package.json` script, two levels deep. Commands built from variables, code a script loads from other files, and `make` or other build tools are not followed. JavaScript and Python are read by text patterns.
- Not judged: settings that switch off an assistant's safety questions or point it at another server, `predev` and other scripts that run before your own commands, secrets handed to an `https://` MCP server, what an MCP server or assistant plugin does, hidden text in a README or other file no instruction file pulls in, and characters written as HTML entities.
- Unencrypted addresses on this computer or a private network are not reported.
- Files over 10 MB are not read. Downloaded dependency folders (`node_modules`), most files git ignores, build-output folders the run leaves out, separate repositories inside the project, symbolic links and binary files are not read. Your own settings in your home folder are not read. Assistant and auto-run settings are read even when git ignores them.
