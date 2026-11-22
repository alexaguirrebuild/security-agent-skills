---
name: finding-verifier
description: Decide whether a candidate security finding is VERIFIED or INFERRED before it enters a report. Use after any audit skill, on output from scanners or other agents, or when the user asks "is this finding real". Demands reproducible evidence and a second method for high and critical findings.
---

# Finding verifier

An agent's confidence is not evidence. This skill is the gate between "the model thinks" and "the report says".

## Inputs
The candidate: asset, claim, severity, and whatever evidence came with it.

## Checks, in order
1. **In scope?** The asset is in the signed authorization. If not, the finding is discarded, whatever it shows.
2. **Reproducible?** There is an exact request (method, URL, headers, body) and the response it produced. Re-run it yourself. If it does not reproduce now, it is INFERRED.
3. **Impact shown, not described?** The response contains the data or effect claimed: another user's rows, a privileged field changed, paid content served. "Could allow" is INFERRED.
4. **Minimal?** The proof read the least data possible and changed nothing. If it modified or deleted third-party data, flag it to the user.
5. **Second method for high and critical.** Confirm through a different path: another account, another client, the code, or the database policy itself.
6. **Patch closes it?** Apply or describe the fix and re-run the same request. The finding is only closed when the original request now fails.

## Output
```
VERIFIED | INFERRED
Asset:
Claim:
Evidence: request → response (status, relevant fields only)
Second method: (high/critical)
Missing: (if INFERRED, exactly what would verify it)
Fix and re-test result:
```

Nothing INFERRED goes into a client report as a finding. It goes into a "to verify" list.
