# 2. Proof and sources

## Two kinds of proof

**Code** shows that the bug is here. A **source** shows that this kind of bug is dangerous and how to fix it. One does not replace the other: a link to OWASP does not make a line of code vulnerable.

## Which sources are trusted

| Group | Examples | Used for |
| --- | --- | --- |
| Standards | MITRE CWE, OWASP, NIST, CISA, RFCs | The class of bug and the general fix |
| Vulnerability databases | GitHub Advisory, OSV, RustSec, NVD | A specific package version |
| Official docs | Next.js, Keycloak, PostgreSQL, Python, Go, Spring | The right way in that technology |

Blogs, Medium, Stack Overflow, Wikipedia, scanner vendors' articles and other models' answers are not accepted. The user Q&A sections of Microsoft Learn are blocked too.

A person adds a new domain through a PR to `sources.json`. Ask one question: is the page's author responsible for this standard or technology?

## Example finding

This is a teaching example, not a bug from a real project.

```markdown
### SEC-001: Another organization's invoice opens by id

- CWE: CWE-639
- OWASP: A01:2025
- Severity: high, any signed-in user can read other companies' financial data
- Location:
  - `src/app/api/invoices/[id]/route.ts:7` — `where: { id: params.id }`
- Data flow: id from the URL → sign-in check only (line 5) → database query without organizationId
- Why it is a vulnerability: a user enters another id and gets the invoice. Looked for a check in middleware and the data layer, found none
- Fix: add organizationId from the session to the condition and return 404 if there is no record
- Sources:
  - [CWE-639](https://cwe.mitre.org/data/definitions/639.html) — "does not prevent one user from gaining access" — this is the same class of bug
  - [OWASP: IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) — "even with complex identifiers, access control checks are essential" — using a UUID instead of a number does not fix it
- Confidence: high, the whole data flow was read
```

## If a page does not open

Some sites block scripts. Use another source from the list. The `--offline` flag checks only the code and the format: such a report is not proven, and the script says so.
