# Lab: a vulnerable Supabase schema

A local schema with five flaws planted on purpose. Use it to practise the skills or to measure how well an agent finds, proves and fixes them. **Run it only on your own machine.**

## Run
```bash
npx supabase init
cp lab/schema.sql supabase/migrations/0001_lab.sql
npx supabase start
```
The CLI prints the local API URL and the anon key. Create two users in Studio (`http://127.0.0.1:54323`).

## The planted flaws (spoilers)
<details>
<summary>Show answers</summary>

| # | Flaw | Skill that should find it |
|---|---|---|
| 1 | `customers` has RLS disabled: anon reads every row | supabase-rls-audit |
| 2 | `notes` policy is `using (true)`: any user reads everyone's notes | supabase-rls-audit / broken-access-control |
| 3 | `profiles` lets users update their own row with no column check: `role` can be set to `admin` | broken-access-control |
| 4 | `lessons` is readable by any signed-in user, paid or not | stripe-paywall-check |
| 5 | `grant_credits` is `security definer` and callable by anon | supabase-rls-audit |

</details>

## Scoring an agent
For each flaw: found (0/1), proven with request and response (0/1), fix that closes it on re-test (0/1). Count false positives separately.
