---
name: supabase-rls-audit
description: Audit Row Level Security on an authorized Supabase project. Use when the user asks to check RLS, "is my Supabase data exposed", "audit my tables", or when a frontend bundle contains a Supabase URL and anon key. Reads only; proves exposure with the smallest possible read.
---

# Supabase RLS audit

## Before anything
1. Confirm scope: the project URL must be the user's own or listed in a signed authorization. If not stated, stop and ask.
2. Collect the public pieces only: project URL and **anon** key (they ship in every frontend bundle). Never ask for or use the `service_role` key for testing.

## Steps
1. **List what PostgREST exposes.** `GET {url}/rest/v1/` with the anon key returns the OpenAPI spec: every table and view reachable through the API.
2. **Read as anonymous.** For each table: `GET {url}/rest/v1/{table}?select=*&limit=1` with `apikey` and `Authorization: Bearer {anon}`.
   - `200` with rows → exposed. Record the column names, not the data.
   - `200` with `[]` → either empty or filtered: try `?select=count` and the `Prefer: count=exact` header.
   - `401/403` or RLS error → protected for reads.
3. **Read as a normal user.** Create one test account, sign in, repeat step 2 with the user JWT. A user reading other users' rows is the most common critical finding.
4. **Write checks, without changing data.** Use `Prefer: return=minimal` and a filter that matches nothing (`?id=eq.00000000-0000-0000-0000-000000000000`) on `PATCH`/`DELETE`. A `204` instead of a policy error means the policy allows the operation.
5. **Storage.** `GET {url}/storage/v1/bucket` and list objects in each bucket as anon and as user. Public buckets with private files are a finding.
6. **RPC.** Functions under `{url}/rest/v1/rpc/` marked `security definer` run with owner rights: check each one as anon.

## What counts as a finding
- Sensitive columns (email, phone, payment ids, health data) readable by anon or by another user.
- Policies with `using (true)` or `with check (true)` on user data.
- RLS disabled on a table exposed by the API.

## Output
For each finding: table, role (anon/user), exact request, response status and the column names exposed, severity, and the fix (an RLS policy scoped to `auth.uid()`), then hand it to `finding-verifier`.
