# 4. Checklist and limits

## Before you open a ticket

- [ ] `check` accepted the report without `--offline`.
- [ ] You traced the data flow in the code yourself for every confirmed finding.
- [ ] The quote is about this bug, not just the general topic.
- [ ] Severity reflects your project: who can call this code and what data is there.
- [ ] The fix does not break related scenarios, and it has a test.
- [ ] You read the "Not checked" section.

## What the agent does not replace

- **Scanners.** Semgrep, Gitleaks and OSV-Scanner find common bugs consistently on every run. The agent is more useful where meaning matters: permissions, isolation between organizations, business rules.
- **Testing the running system.** Code does not show server, cloud or network settings.
- **A pentest or a person.** Two runs can give different findings, so use `/security-audit` for risky areas. An empty report does not mean the code is secure.

## How to tell whether the agent is useful

Take 5-10 vulnerabilities you have already fixed, restore the old version of the code and run the agent. Record how many it found, how many findings were false and whether three runs in a row agree. After changing the prompt, repeat on the same set.
