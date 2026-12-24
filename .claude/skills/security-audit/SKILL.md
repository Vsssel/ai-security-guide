---
name: security-audit
description: Full security audit of one area. Runs security-reviewer twice, joins the two reports, then has security-verifier challenge every finding. Use for risky areas (sign-in, permissions, payments, files) or before a release. For a quick look, call security-reviewer alone.
---

One review can miss a serious bug that the next one finds. This runs two independent reviews and a check of both.

You need the **area** (folders or one flow) and the **roles** (who may do what). If either is missing, ask for it: without roles, permission bugs turn into questions.

1. **Review twice, at the same time.** Start two `security-reviewer` agents. Give both the area, the roles and the existing protection in the same words. Tell each only its own report name, and do not mention the other one:
   - `docs/security/reports/YYYY-MM-DD-<area>-run1.md`. Order: start at the entry points and follow the data inwards.
   - `docs/security/reports/YYYY-MM-DD-<area>-run2.md`. Order: start at the dangerous operations and shared helpers, and follow the callers outwards.
2. **Join.** `python3 .claude/security/merge.py docs/security/reports/YYYY-MM-DD-<area>.md RUN1.md RUN2.md`, with the full path of each report. It drops nothing silently. Do not join by hand.
3. **Verify.** Start one `security-verifier` agent on the joined report, with the same roles. It also settles the findings marked "possible duplicate".
4. **Reply.** Give the path of the joined report and list the findings by severity: what is wrong, where, and how many runs saw it. Then what the verifier moved or rejected and why, and what nobody checked.

If a run gives no report, say so and do not present the other one as a double review. Never write "the code is secure". Remind the person to trace each confirmed finding before opening a ticket, and that a report about unfixed bugs does not belong in a public repository.
