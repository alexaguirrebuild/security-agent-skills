---
name: broken-access-control
description: Test authorization logic in an authorized web app with two test accounts - IDOR, privilege escalation through editable profile fields, and server functions callable without a session. Use when the user asks to check "can one user see another's data", "can I become admin", or to audit API routes and edge functions.
---

# Broken access control

## Setup
- Confirm written authorization and scope first; stop if missing.
- Create **two** normal test accounts, A and B, with realistic synthetic identities (no `test@` addresses). Never use real users' accounts.

## 1. IDOR (A reads or edits B's objects)
1. As B, create one object of each type (profile, order, note, file).
2. As A, request each B object by id through every route that takes an id: REST, RPC, Next.js API routes, server actions.
3. Swap ids in query strings, path params and JSON bodies. Try sequential ids if they are not UUIDs.
4. Finding: A gets `200` with B's data, or a write succeeds on B's object.

## 2. Privilege escalation through your own profile
1. Find the profile update call the app makes (`PATCH /rest/v1/profiles?id=eq.{me}` or an API route).
2. Replay it adding fields the UI never sends: `role`, `is_admin`, `plan`, `credits`, `org_id`.
3. Re-read the profile. If the field changed, check whether the app now grants admin screens or paid features.
4. Fix: a column-level policy or a trigger that rejects changes to privileged columns from the user role.

## 3. Functions without a session
1. List server functions (edge functions, `/api/*`, RPC).
2. Call each without the `Authorization` header and with A's token on B's data.
3. Finding: data returned or action performed without a valid session, or the function trusts a `user_id` sent in the body instead of the one in the token.

## Output
Exact request and response for each case, the account that made it, impact in one sentence, and the server-side check that closes it. Send every candidate to `finding-verifier`.
