<img src=".github/assets/banner.png" alt="security-agent-skills. No evidence, no finding. Claude Code skills to audit AI-built SaaS." width="100%">

<div align="center">

[![Claude Code skills](https://img.shields.io/badge/Claude%20Code-skills-2B3BFF?style=for-the-badge&labelColor=05060A)](skills)
[![Supabase](https://img.shields.io/badge/Supabase-RLS-2B3BFF?style=for-the-badge&logo=supabase&logoColor=white&labelColor=05060A)](skills/supabase-rls-audit/SKILL.md)
[![Stripe](https://img.shields.io/badge/Stripe-paywalls-2B3BFF?style=for-the-badge&logo=stripe&logoColor=white&labelColor=05060A)](skills/stripe-paywall-check/SKILL.md)
[![License MIT](https://img.shields.io/badge/License-MIT-2B3BFF?style=for-the-badge&labelColor=05060A)](LICENSE)

</div>

---

Skills for Claude Code (and any agent that reads `SKILL.md`) to audit the apps people now ship in days with AI: Next.js or similar frontends on Supabase, with Stripe for payments.

They encode one rule I apply in every engagement: **no reproducible request and response, no finding.** An agent that "found an RLS issue" is a hypothesis until it shows the request, the response and the data it should not have seen.

Built by [Alex Aguirre](https://theovercode.ai/proyectos) (THEOVERCODE, Madrid). I use these patterns in authorized security assessments, approved under Anthropic's Cyber Verification Program and OpenAI's Daybreak Blue.

## What's inside

| Skill | What it checks |
|---|---|
| [`supabase-rls-audit`](skills/supabase-rls-audit/SKILL.md) | Tables readable or writable with the public anon key, missing or `using (true)` policies, exposed storage buckets |
| [`broken-access-control`](skills/broken-access-control/SKILL.md) | IDOR between two accounts, self-promotion to admin by editing your own profile, server functions without a session |
| [`stripe-paywall-check`](skills/stripe-paywall-check/SKILL.md) | Paid content gated only in the UI, unsigned webhooks, plan or price trusted from the client |
| [`finding-verifier`](skills/finding-verifier/SKILL.md) | Turns a candidate into VERIFIED or INFERRED, with the missing evidence named |

Plus:

- [`lab/`](lab/README.md): a local Supabase schema with five flaws planted on purpose, to practise the skills and to measure agents against known answers.
- [`tools/ovc-triage.cjs`](tools/ovc-triage.cjs): the first-pass triage I run on every authorized target. Finds the real origin behind Cloudflare (DNS, SPF, crt.sh, optional Shodan), probes exposed database and admin ports on it, pulls Supabase, Firebase and Stripe keys from the JS bundles, checks 35 sensitive Supabase tables for open RLS, and writes an `OPPLAN.md` and a `findings_validated.md` to `./triage-out/`. Node 18+, no dependencies.
  ```bash
  node tools/ovc-triage.cjs https://app.example-you-own.com --no-shodan
  ```
- [`guides/`](guides/): my field guides, in Spanish, for [nmap](guides/nmap-es.md) and [Shodan](guides/shodan-es.md) in web-app audits.


## How a finding is born

```mermaid
flowchart LR
    S["Scope in writing"] --> T["ovc-triage.cjs<br/>origin, ports, keys in bundles, open tables"]
    T --> C["Candidate<br/>from an audit skill"]
    C --> V{"finding-verifier"}
    V -->|"request + response + data seen"| OK["VERIFIED<br/>with the patch that closes it"]
    V -->|"something missing"| IN["INFERRED<br/>names the missing evidence"]
```

## Install

```bash
git clone https://github.com/alexaguirrebuild/security-agent-skills
cp -r security-agent-skills/skills/* ~/.claude/skills/
```

Then ask Claude Code something like *"audit the RLS of this Supabase project"* or *"run finding-verifier on this candidate"*.

## Rules of use

- Only on systems you own or have **written, signed authorization** to test. The skills stop and ask if scope is not stated.
- Prove impact with the smallest read possible. Never modify, delete or exfiltrate third-party data.
- Every finding ships with the patch that closes it.

## License

MIT. Use it, fork it, improve it.
