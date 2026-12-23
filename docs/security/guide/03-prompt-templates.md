# 3. Prompt templates

The agent already contains the rules, format and sources. The prompt only needs the area and context.

## Basic

```text
@agent-security-reviewer
Area: <folders or flow>
Roles: <role: what it may do>
Existing protection: <middleware, gateway, database policy or "unknown">
Must check: <2-3 scenarios>
Out of scope: <what to skip>
```

## Permissions and organizations

```text
@agent-security-reviewer
Area: src/app/api and server actions
Roles: owner manages the organization, member can only read
For every entry point, check that organizationId comes from the session, not the request,
and that the role is checked on the server, not only in the interface.
Add a table to "Map": entry point, sign-in check, role check, object check.
```

## Sign-in and invitations

```text
@agent-security-reviewer
Area: OIDC sign-in, sessions, invitation links
Check state, nonce and PKCE, token signature and audience validation, invitation expiry and
single use, redirect addresses after sign-in, and session revocation when a role changes.
```

## Files

```text
@agent-security-reviewer
Area: file upload and download
Check type and size on the server, the object name, permissions before issuing a signed link,
link expiry, bucket visibility, and HTML or SVG served from the application's domain.
```

## Dependencies

```text
@agent-security-reviewer
Area: dependencies. Take exact versions from the lock file.
Check direct dependencies with osv. For each vulnerability, find out whether the affected
function is used. If the code does not show this, put it in "Suspicions".
```

## LLM features

```text
@agent-security-reviewer
Area: code that calls an LLM
Check whether untrusted text reaches the instructions, which tools the model can use,
whether the user's permissions are checked on each tool call, how the model's answer is
displayed, and whether unnecessary data is sent to the model.
```

## Re-check

```text
@agent-security-reviewer
This is a re-check, not a search from scratch.
Read docs/security/reports/<file>.md. For each SEC finding, say whether it is fixed,
still there or could not be checked, with the current line of code. List new findings separately.
```
