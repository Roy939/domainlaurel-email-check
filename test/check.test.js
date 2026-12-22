"use strict";

const { test } = require("node:test");
const assert = require("node:assert");
const {
  cleanDomain,
  checkSpf,
  checkDmarc,
  gradeFor,
} = require("../bin/domainlaurel-email-check.js");

test("cleanDomain accepts domains, URLs and emails", () => {
  assert.strictEqual(cleanDomain("Example.COM"), "example.com");
  assert.strictEqual(cleanDomain("https://www.example.com/path?x=1"), "example.com");
  assert.strictEqual(cleanDomain("owner@example.com"), "example.com");
  assert.strictEqual(cleanDomain("not a domain"), null);
  assert.strictEqual(cleanDomain(""), null);
});

test("SPF: -all scores full, +all scores zero, missing scores zero", () => {
  assert.strictEqual(checkSpf(["v=spf1 include:_spf.google.com -all"]).score, 30);
  assert.strictEqual(checkSpf(["v=spf1 +all"]).score, 0);
  assert.strictEqual(checkSpf(["some-verification=abc"]).found, false);
  assert.strictEqual(checkSpf(["v=spf1 -all", "v=spf1 ~all"]).score, 5);
});

test("DMARC: reject > quarantine > none > missing", () => {
  assert.strictEqual(checkDmarc(["v=DMARC1; p=reject; rua=mailto:a@b.com"]).score, 40);
  assert.strictEqual(checkDmarc(["v=DMARC1; p=quarantine; rua=mailto:a@b.com"]).score, 32);
  assert.strictEqual(checkDmarc(["v=DMARC1; p=none; rua=mailto:a@b.com"]).score, 15);
  assert.strictEqual(checkDmarc([]).found, false);
});

test("DMARC: pct below 100 scales the score down", () => {
  assert.strictEqual(checkDmarc(["v=DMARC1; p=reject; pct=50; rua=mailto:a@b.com"]).score, 20);
});

test("gradeFor maps scores to letters", () => {
  assert.strictEqual(gradeFor(100), "A");
  assert.strictEqual(gradeFor(85), "B");
  assert.strictEqual(gradeFor(72), "C");
  assert.strictEqual(gradeFor(50), "D");
  assert.strictEqual(gradeFor(12), "F");
});
