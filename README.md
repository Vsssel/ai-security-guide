# ai-security-guide

A Claude Code agent that finds vulnerabilities in code and proves each one with a line of code and a quote from an official source. It works with any language. The approach follows [ai-qa-guide](https://github.com/madiaslanov/ai-qa-guide): one session, one charter, a Markdown report, and confirmed issues kept apart from suspicions.

## Installation

You need Claude Code and Python 3.9+. No extra packages.

1. Read the project's own `.claude/`, `CLAUDE.md` and `.mcp.json` first, if you did not write them. Claude Code loads them as instructions and settings, and this kit cannot protect you from them.
2. Copy `.claude/agents/`, `.claude/security/`, `.claude/skills/`, `.claude/settings.json` and `docs/security/` into the root of the project you want to review.
   If the project already has `.claude/settings.json`, don't replace it. Add the `allow` and `deny` rules from ours: `deny` keeps `.env` files and private keys unread.
3. Run `claude` in the project root and accept the folder trust prompt. The agent's protective hook does not work without it.

## Usage

```text
@agent-security-reviewer Review src/app/api: access control and file uploads
```

For risky areas (sign-in, permissions, payments, files), use the full audit. It runs two independent reviews, joins them and has a second agent challenge every finding, because one run can miss a bug that the next one finds:

```text
/security-audit src/app/api. Roles: owner manages the organization, member can only read
```

Or run the whole session as the agent: `claude --agent security-reviewer`.

The report is saved in `docs/security/reports/`. To check it again, for example in CI:

```bash
python3 .claude/security/sources.py check docs/security/reports/FILE.md
```

## How the proofs are enforced

Asking for "reliable links only" is not enough, because a model can invent an address or a quote. So an ordinary script checks the report.

| What is checked | How |
| --- | --- |
| The source is reliable | Its domain is in `sources.json`. Blogs, forums and vendor articles are rejected |
| The link works | The script opens the page |
| The quote is real | The script looks for its text on that page |
| The CWE is right | The number matches the MITRE page title, and the category matches OWASP Top 10:2025 |
| The code exists | The quoted code is on that line of the file |

The script does not check meaning: whether the quote fits the finding and whether the reasoning is right. `security-verifier` challenges that, and a person decides.

Reports name unfixed bugs. Don't commit them to a public repository.

## Files

| File | Purpose |
| --- | --- |
| `.claude/agents/security-reviewer.md` | The agent |
| `.claude/agents/security-verifier.md` | Second agent: keeps, moves or rejects each finding |
| `.claude/skills/security-audit/` | The full audit: two reviews, join, verify |
| `.claude/security/sources.json` | The list of trusted sources, changed only through a PR |
| `.claude/security/catalog.json` | CWE → OWASP Top 10:2025 → Cheat Sheet, built from the OWASP repositories |
| `.claude/security/sources.py` | Finds, reads and checks sources |
| `.claude/security/code.py` | Lists and searches code, and says what a cut result left out |
| `.claude/security/merge.py` | Joins the reports of several runs. Drops nothing silently |
| `.claude/security/guard.py` | Limits commands, reads (project files only, never `.env` or keys) and writes (reports only) |

## Guide

1. [Preparing a session](docs/security/guide/01-preparation.md)
2. [Proof and sources](docs/security/guide/02-evidence.md)
3. [Prompt templates](docs/security/guide/03-prompt-templates.md)
4. [Checklist and limits](docs/security/guide/04-checklist.md)

The CWE to OWASP mapping comes from [OWASP Top 10](https://github.com/OWASP/Top10), and the links to fixes come from the [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries). Both projects are licensed under CC BY-SA 4.0.
