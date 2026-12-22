# Can a scammer send email pretending to be your business?

**Free tool. One command. Plain-English grade.** It checks the public
records that decide whether fake email from your domain gets blocked —
or lands in your customer's inbox looking legit.

No passwords. No logins. No signup. It only reads DNS records your
domain already publishes to the whole internet.

```bash
npx domainlaurel-email-check yourbusiness.com
```

> Most small businesses we scan grade **C or worse**. DMARC missing or
> set to monitor-only means a fake invoice from your own domain sails
> through. That's the scam that empties bank accounts.

## What it checks

| Check | Plain English | Worth |
|---|---|---|
| **DMARC** | The instruction that tells receiving servers to **block** fake email (`p=reject` is the goal) | 40 pts |
| **SPF** | The list of servers allowed to send email for you (`-all` = everyone else is rejected) | 30 pts |
| **DKIM** | The cryptographic signature on your real email that receivers can verify | 20 pts |
| **MX** | Where your email is delivered | 10 pts |

**Grades:** A (90+) well protected · B (80+) mostly protected ·
C (65+) partially protected · D (50+) weak · F (under 50) not protected.

## Real example

Actual output, December 2026 — even Amazon doesn't grade an A:

```text
$ npx domainlaurel-email-check amazon.com
────────────────────────────────────────────────────────────────
  amazon.com  —  Grade C  (72/100)
  Partially protected. A scammer's fake email could still get through.
────────────────────────────────────────────────────────────────

✓ DMARC — the block-fakes instruction
    DMARC policy is p=quarantine: fake email goes to spam/junk. Good — p=reject is the final step.

✓ SPF — who's allowed to send for you
    SPF ends in -all (hard fail): servers not on the list are rejected. Strongest setting.

✗ DKIM — the signature on your real email
    No DKIM key found under common selector names. DKIM may still be set up under a custom selector this tool can't guess — the full scan at domainlaurel.com digs deeper.

✓ MX — where your email is delivered
    Mail servers (MX) found: amazon-smtp.amazon.com.

────────────────────────────────────────────────────────────────
  Want the full picture — SSL, security headers, exact
  copy-paste fixes, and daily watching so it stays fixed?
  Free scan, no signup:  https://domainlaurel.com
  We fix it for you:     https://domainlaurel.com/done-for-you
────────────────────────────────────────────────────────────────
```

See how 42 big brands grade: **https://domainlaurel.com/leaderboard**

## Quick start

Requires [Node.js](https://nodejs.org) 18+. Zero dependencies.

```bash
# Run it without installing
npx domainlaurel-email-check yourbusiness.com

# Machine-readable output for scripts and AI agents
npx domainlaurel-email-check yourbusiness.com --json

# Or clone and run
git clone https://github.com/RoyThompson38/domainlaurel-email-check.git
cd domainlaurel-email-check
node bin/domainlaurel-email-check.js yourbusiness.com
```

Accepts a bare domain, a URL, or an email address — it extracts the domain.

## For AI agents

This repo ships a [`SKILL.md`](SKILL.md) so agents (Claude and friends)
can install it as a skill: when to run it, how to read the grade, and
when to hand the user the full free scan. Point your agent at this repo
and ask *"can someone spoof email from my domain?"*

## What this tool doesn't do

- It can't guess custom DKIM selector names, so "DKIM not found" means
  "not under common selectors," not "not set up."
- It's the quick check. The **full free scan** at
  [domainlaurel.com](https://domainlaurel.com) also grades SSL expiry,
  security headers, CAA and subdomain policy — and paid tiers add
  **guided fix-it**: the exact DNS records to paste, in plain English,
  verified by rescan. Your team never becomes DNS support.
- It never asks for a password and never logs in to anything. Guided
  fixes only: you paste, we verify.

## Want it fixed without thinking about it?

**[DomainLaurel Done-For-You](https://domainlaurel.com/done-for-you)** —
we make your business email un-spoofable, you do nothing. Free scan
first, paste records once (~10 minutes), we verify until you grade A/B,
watch your domain daily, and send a monthly evidence report you can
hand your cyber-insurance carrier. $149/mo per domain, no setup fee,
cancel anytime. (Evidence of controls — we're careful never to call
it certification.)

MSPs and web agencies: wholesale is 40% off list, free branded scans
for your clients. Details at [domainlaurel.com](https://domainlaurel.com).

## Why we built this

I'm Roy Thompson, founder of DomainLaurel. I scanned my own domains and
graded a **C (63)** — DMARC on monitor-only, fake invoices from my own
domain would have landed looking legit. Fixed it same day, built the
scanner so nobody else has to learn that the hard way. This CLI is the
free, open-source front door. The full product — monitoring, guided
fixes, evidence reports — lives at
**[domainlaurel.com](https://domainlaurel.com)**.

Run your domain. Tell me your grade. If the result looks wrong, I want
to hear that too — open an issue.

## License

MIT — use it, fork it, ship it. See [LICENSE](LICENSE).
