# 1. Preparing a session

## Charter

One session covers one area. "Review the whole project" gives a shallow report.

| Weak | Strong |
| --- | --- |
| Check security | Check whether an employee of one organization can read another's data through `src/app/api/organizations` |
| Find auth bugs | Review accepting invitations: link expiry, reuse, role |

## What to give the agent

- The area: folders or one flow.
- Roles, and who may do what. Without this, permission bugs turn into questions.
- Where protection already exists: middleware, gateway, database policy.
- What is already known and should not be repeated.

Do not give it passwords, tokens or a `.env` with real values.

## Suggested order for a new project

1. Access control and isolation between organizations.
2. Sign-in, sessions, invitations, password reset.
3. File uploads and links to files.
4. Database queries, shell commands and requests to external addresses.
5. Dependencies.
6. LLM calls, if there are any.

## Before using it on work code

The agent sends the code it reads to the model. For company code, get approval first and make sure the repository contains no secrets.
