# Security policy

Axiom Shield is a defensive tool. A bypass of it is a security issue for the people who run it, so please report it privately first.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. That creates a private advisory only the maintainer can see. If that is not available to you, email axiom@deployaxiom.com with "axiom-shield security" in the subject.

Please include:
- the module (M1 taint gate, M2 exit guard or M3 pinning) and host (Hermes or Claude Code), with versions;
- the commit you tested;
- the smallest trace, tool call or config that shows the issue, using synthetic data only.

Please do not open a public issue or pull request for an unfixed bypass, and do not test against systems you do not own.

## What to expect

You will get an acknowledgement within 7 days. Confirmed issues are fixed or documented under "Known limits" in the README, with credit if you want it. This is a small open-source project with no bug bounty.

## Scope

In scope: a way to make a gated action run without the owner's approval while the gate is enabled and configured as documented, a pinning bypass, a planted canary or secret that gets out in a form the README says M2 covers, a fail-open path, or a log that leaks raw arguments or results.

Already known and documented (not new reports unless you find something beyond them): the items under "Known limits" and "Limits" in the README, including that a same-user agent with an unrestricted shell is not contained by these hooks.
