#!/usr/bin/env node
"use strict";

/**
 * domainlaurel-email-check
 *
 * Can a scammer send email pretending to be your business?
 * Checks a domain's email-spoofing protection (SPF, DMARC, DKIM, MX)
 * using public DNS records only. No passwords, no logins, no signup.
 *
 * Full free scan with guided fixes: https://domainlaurel.com
 */

const dns = require("node:dns").promises;

const COMMON_DKIM_SELECTORS = [
  "default", "google", "selector1", "selector2", "k1", "k2", "k3",
  "s1", "s2", "mail", "dkim", "smtp", "mandrill", "zoho",
  "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
  "key1", "key2", "everlytickey1", "everlytickey2", "mxvault",
  "pic", "dkim1", "dkim2", "a1", "a2",
];

function cleanDomain(input) {
  if (!input) return null;
  let d = String(input).trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "");
  d = d.split("/")[0].split("?")[0].split("#")[0];
  if (d.includes("@")) d = d.split("@").pop();
  d = d.replace(/:\d+$/, "").replace(/\.$/, "").replace(/^www\./, "");
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)) {
    return null;
  }
  return d;
}

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("DNS lookup timed out")), ms)
    ),
  ]);
}

/**
 * DNS-over-HTTPS fallback (Cloudflare). Some networks/proxies refuse
 * TXT and MX lookups over plain DNS; DoH still reads the same public
 * records. Native DNS is always tried first.
 */
async function dohQuery(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await withTimeout(
    fetch(url, { headers: { accept: "application/dns-json" } }),
    8000
  );
  if (!res.ok) throw new Error(`DNS-over-HTTPS returned ${res.status}`);
  const body = await res.json();
  if (body.Status === 3) return []; // NXDOMAIN — name does not exist
  if (body.Status !== 0) throw new Error(`DNS status ${body.Status} for ${name}`);
  return (body.Answer || []).filter((a) => a.type === (type === "TXT" ? 16 : 15));
}

function parseDohTxt(data) {
  // DoH TXT data looks like: "\"v=DMARC1;\" \"p=reject;\""
  const chunks = [...data.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  return chunks.length ? chunks.join("") : data;
}

async function txtRecords(name) {
  try {
    const records = await withTimeout(dns.resolveTxt(name), 8000);
    return records.map((chunks) => chunks.join(""));
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    // Lookup was refused/blocked — fall back to DNS-over-HTTPS.
    // If that also fails, throw: a failed lookup must never be
    // reported as "no record found".
    const answers = await dohQuery(name, "TXT");
    return answers.map((a) => parseDohTxt(a.data));
  }
}

async function mxRecords(domain) {
  try {
    const records = await withTimeout(dns.resolveMx(domain), 8000);
    return records.sort((a, b) => a.priority - b.priority);
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    const answers = await dohQuery(domain, "MX");
    return answers
      .map((a) => {
        const [priority, exchange] = a.data.split(/\s+/);
        return { priority: parseInt(priority, 10), exchange: (exchange || "").replace(/\.$/, "") };
      })
      .sort((a, b) => a.priority - b.priority);
  }
}

function checkSpf(txts) {
  const spf = txts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const result = { found: spf.length > 0, records: spf, score: 0, notes: [] };

  if (spf.length === 0) {
    result.notes.push(
      "No SPF record. Nothing tells receiving mail servers which servers are allowed to send email for this domain."
    );
    return result;
  }
  if (spf.length > 1) {
    result.notes.push(
      `Found ${spf.length} SPF records. Only one is allowed — mail servers may ignore all of them. Merge them into a single record.`
    );
    result.score = 5;
    return result;
  }

  const record = spf[0];
  const lookups = (record.match(/\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)/gi) || []).length;
  if (lookups > 10) {
    result.notes.push(
      `SPF record uses about ${lookups} DNS lookups. The limit is 10 — over that, SPF checks fail outright.`
    );
  }

  if (/-all\b/i.test(record)) {
    result.score = lookups > 10 ? 15 : 30;
    result.notes.push("SPF ends in -all (hard fail): servers not on the list are rejected. Strongest setting.");
  } else if (/~all\b/i.test(record)) {
    result.score = lookups > 10 ? 12 : 24;
    result.notes.push("SPF ends in ~all (soft fail): unlisted servers are flagged but usually still delivered. -all is stronger once you're sure the list is complete.");
  } else if (/\?all\b/i.test(record)) {
    result.score = 10;
    result.notes.push("SPF ends in ?all (neutral): it says nothing either way, so it barely protects you.");
  } else if (/\+all\b/i.test(record)) {
    result.score = 0;
    result.notes.push("SPF ends in +all: that tells the world ANY server may send as you. Remove this immediately.");
  } else {
    result.score = 12;
    result.notes.push("SPF record has no clear ending (-all / ~all). Receiving servers have to guess.");
  }
  return result;
}

function checkDmarc(txts) {
  const dmarc = txts.filter((t) => /^v=DMARC1(\s|;|$)/i.test(t.trim()));
  const result = { found: dmarc.length > 0, records: dmarc, policy: null, score: 0, notes: [] };

  if (dmarc.length === 0) {
    result.notes.push(
      "No DMARC record. Even if SPF/DKIM fail, receiving servers get no instruction to block fake email — this is the setting that actually stops spoofing."
    );
    return result;
  }
  if (dmarc.length > 1) {
    result.notes.push(`Found ${dmarc.length} DMARC records. Only one is allowed — merge them.`);
  }

  const record = dmarc[0];
  const tags = {};
  for (const part of record.split(";")) {
    const [k, v] = part.split("=").map((s) => (s || "").trim().toLowerCase());
    if (k) tags[k] = v;
  }
  result.policy = tags.p || null;
  const pct = tags.pct ? parseInt(tags.pct, 10) : 100;

  if (tags.p === "reject") {
    result.score = 40;
    result.notes.push("DMARC policy is p=reject: fake email that fails checks is blocked outright. This is the goal.");
  } else if (tags.p === "quarantine") {
    result.score = 32;
    result.notes.push("DMARC policy is p=quarantine: fake email goes to spam/junk. Good — p=reject is the final step.");
  } else if (tags.p === "none") {
    result.score = 15;
    result.notes.push("DMARC policy is p=none (monitor only): you're watching, but fake email still gets delivered. Move to quarantine, then reject.");
  } else {
    result.score = 5;
    result.notes.push("DMARC record exists but has no clear policy (p=). It isn't protecting you yet.");
  }

  if (!Number.isNaN(pct) && pct < 100) {
    result.score = Math.round(result.score * (pct / 100));
    result.notes.push(`DMARC only applies to ${pct}% of mail (pct=${pct}). Raise it to 100 when you're confident.`);
  }
  if (!tags.rua) {
    result.notes.push("No DMARC reporting address (rua=), so you can't see who's trying to spoof you.");
  }
  return result;
}

async function checkDkim(domain) {
  // Wildcard-DNS guard: if a made-up selector also "finds" a key,
  // the domain answers every subdomain the same way and DKIM
  // results can't be trusted.
  try {
    const probe = `dl-probe-${Math.random().toString(36).slice(2, 10)}`;
    const probeTxts = await txtRecords(`${probe}._domainkey.${domain}`);
    if (probeTxts.some((t) => /v=DKIM1|k=rsa|p=[A-Za-z0-9+/=]{40,}/i.test(t))) {
      return {
        found: false,
        selectors: [],
        score: 0,
        notes: [
          "This domain uses wildcard DNS (every subdomain answers the same), so DKIM selectors can't be verified from outside. The full scan at domainlaurel.com works around this.",
        ],
      };
    }
  } catch {
    /* probe failed — fall through to normal selector checks */
  }

  const checks = COMMON_DKIM_SELECTORS.map(async (selector) => {
    let txts;
    try {
      txts = await txtRecords(`${selector}._domainkey.${domain}`);
    } catch {
      return null; // selector lookup failed — treat as not found, note covers it
    }
    const hit = txts.find((t) => /v=DKIM1|k=rsa|p=[A-Za-z0-9+/=]{40,}/i.test(t));
    return hit ? { selector, record: hit } : null;
  });
  const found = (await Promise.all(checks)).filter(Boolean);
  const result = { found: found.length > 0, selectors: found, score: 0, notes: [] };

  if (found.length > 0) {
    result.score = 20;
    result.notes.push(
      `DKIM signing found (selector${found.length > 1 ? "s" : ""}: ${found.map((f) => f.selector).join(", ")}). Your real email carries a cryptographic signature receivers can verify.`
    );
  } else {
    result.notes.push(
      "No DKIM key found under common selector names. DKIM may still be set up under a custom selector this tool can't guess — the full scan at domainlaurel.com digs deeper."
    );
  }
  return result;
}

function gradeFor(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

function verdictFor(grade, dmarc) {
  if (grade === "A") return "Well protected. Fake email from this domain should be blocked.";
  if (grade === "B") return "Mostly protected, with a gap or two worth closing.";
  if (grade === "C") return "Partially protected. A scammer's fake email could still get through.";
  if (dmarc.policy === "none" || !dmarc.found) {
    return "Not protected. Someone can likely send email pretending to be this domain today.";
  }
  return "Weak protection. Fake email from this domain has a real chance of landing.";
}

async function checkDomain(domain) {
  const [rootTxt, dmarcTxt, mx, dkim] = await Promise.all([
    txtRecords(domain),
    txtRecords(`_dmarc.${domain}`),
    mxRecords(domain),
    checkDkim(domain),
  ]);

  const spf = checkSpf(rootTxt);
  const dmarc = checkDmarc(dmarcTxt);
  const nullMx = mx.length === 1 && (mx[0].exchange === "." || mx[0].exchange === "");
  const mxResult = {
    found: mx.length > 0,
    records: mx,
    score: mx.length > 0 ? 10 : 0,
    notes: [
      nullMx
        ? "Null MX: this domain declares it receives no email at all. Correct setup for a domain that never sends or receives mail."
        : mx.length > 0
          ? `Mail servers (MX) found: ${mx.map((m) => m.exchange).join(", ")}.`
          : "No MX records — this domain doesn't appear to receive email. (Fine for a domain that never sends or receives mail, as long as SPF/DMARC still lock it down.)",
    ],
  };

  const score = spf.score + dmarc.score + dkim.score + mxResult.score;
  const grade = gradeFor(score);

  return {
    domain,
    grade,
    score,
    verdict: verdictFor(grade, dmarc),
    checks: { dmarc, spf, dkim, mx: mxResult },
    fullScan: `https://domainlaurel.com`,
  };
}

function printReport(r) {
  const line = "─".repeat(64);
  console.log(line);
  console.log(`  ${r.domain}  —  Grade ${r.grade}  (${r.score}/100)`);
  console.log(`  ${r.verdict}`);
  console.log(line);

  const sections = [
    ["DMARC — the block-fakes instruction", r.checks.dmarc],
    ["SPF — who's allowed to send for you", r.checks.spf],
    ["DKIM — the signature on your real email", r.checks.dkim],
    ["MX — where your email is delivered", r.checks.mx],
  ];
  for (const [title, check] of sections) {
    console.log(`\n${check.found ? "✓" : "✗"} ${title}`);
    for (const note of check.notes) console.log(`    ${note}`);
  }

  console.log(`\n${line}`);
  console.log("  Want the full picture — SSL, security headers, exact");
  console.log("  copy-paste fixes, and daily watching so it stays fixed?");
  console.log("  Free scan, no signup:  https://domainlaurel.com");
  console.log("  We fix it for you:     https://domainlaurel.com/done-for-you");
  console.log(line);
}

function usage() {
  console.log(`domainlaurel-email-check — can a scammer spoof your email?

Usage:
  npx domainlaurel-email-check <domain>
  node bin/domainlaurel-email-check.js <domain> [--json]

Examples:
  npx domainlaurel-email-check yourbusiness.com
  npx domainlaurel-email-check amazon.com --json

Checks SPF, DMARC, DKIM and MX using public DNS only.
No passwords, no logins. Full free scan: https://domainlaurel.com`);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    usage();
    process.exit(args.length === 0 ? 2 : 0);
  }
  const json = args.includes("--json");
  const domain = cleanDomain(args.find((a) => !a.startsWith("--")));
  if (!domain) {
    console.error("Please pass a valid domain, e.g.  npx domainlaurel-email-check yourbusiness.com");
    process.exit(2);
  }
  const report = await checkDomain(domain);
  if (json) console.log(JSON.stringify(report, null, 2));
  else printReport(report);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`Check failed: ${err.message}`);
    process.exit(1);
  });
}

module.exports = { checkDomain, cleanDomain, checkSpf, checkDmarc, gradeFor };
