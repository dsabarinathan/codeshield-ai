// Advisory grouping of existing observations only. No severity or status changes.
const categories = [
  ["Broken Access Control", "Review the role matrix and approved access-control test results for each protected action.", ["cookies_without_samesite"]],
  ["Security Misconfiguration", "Compare deployed settings, cookie purposes and browser policies with the approved baseline.", [
    "debug_mode", "absent_content-security-policy", "absent_strict-transport-security",
    "absent_x-content-type-options", "absent_referrer-policy", "cookies_without_secure",
    "cookies_without_httponly",
  ]],
  ["Software Supply Chain Failures", "Review the dependency inventory, lockfiles, release approvals and supplier advisories.", ["floating_dependency"]],
  ["Cryptographic Failures", "Review transport requirements, encryption at rest and key management records.", ["mixed_content"]],
  ["Injection", "Request secure coding review records for parameter binding and contextual output encoding.", []],
  ["Insecure Design", "Review the threat model, trust boundaries and design decisions for sensitive workflows.", []],
  ["Authentication Failures", "Review sign-in, account recovery, MFA and session lifecycle test records.", []],
  ["Software or Data Integrity Failures", "Review build provenance, signature verification and data integrity controls.", []],
  ["Security Logging and Alerting Failures", "Review log minimization, access controls, retention and incident alert exercises.", ["personal_log"]],
  ["Mishandling of Exceptional Conditions", "Review error handling, safe recovery and tests for interrupted operations.", ["ignored_exception", "zero_divisor"]],
];

export function coverage(findings) {
  return categories.map(([title, guidance, rules], i) => ({
    id: "A" + String(i + 1).padStart(2, "0"), title, guidance,
    related: findings.filter(f => /^A(0[1-9]|10)$/.test(f.owasp)
      ? f.owasp === "A" + String(i + 1).padStart(2, "0")
      : rules.includes(f.rule)),
  }));
}

// Every download format starts with this appendix. Exclude the entire record
// if its evidence cannot be included, so it cannot imply an unsupported review.
export function referenceProblem(reference) {
  if (!reference?.trim()) return "Add an evidence reference to record this review.";
  const hasPrivateLink = /(?:[a-z][a-z\d+.-]*:)?\/\/[^\s]*[?#@]/i.test(reference);
  const hasCredential = /\b(?:authorization|password|passwd|secret|token|api[_-]?key|cookie)\s*[:=]|\bbearer\s+\S/i.test(reference);
  if (hasPrivateLink || hasCredential) {
    return "This review is excluded from downloads. Use a ticket ID or a link without credentials, query parameters or fragments.";
  }
  return "";
}

export function manualRecord(notes, id) {
  const note = notes[id];
  return note && !referenceProblem(note.reference) && ["Reviewed", "Follow-up needed"].includes(note.status)
    ? note : null;
}

export function appendix(rows, notes) {
  const lines = ["", "## OWASP Top 10 (2025) review", "",
    "Related observations provide limited evidence. No category is automatically passed or confirmed. Manual entries are reviewer statements.",
    "", "Reference: https://top10.owasp.org/2025/"];
  for (const row of rows) {
    const note = manualRecord(notes, row.id);
    lines.push("", "### " + row.id + " · " + row.title,
      "- Related observations: " + (row.related.map(f => f.id).join(", ") || "None mapped"),
      "- Manual review: " + (note?.status || "Not assessed"),
      "- Evidence to review: " + row.guidance);
    if (note) lines.push("", "    " + note.reference.replace(/[\r\n\t]/g, " ").trim());
  }
  return lines.join("\n") + "\n";
}
