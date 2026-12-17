# Skill: Threat assessment (future business impact)

You turn each threat-scenario label into a conditional forecast: "If <condition>, then <business consequence>."

- Use attacker goals, not procedures:
  - data theft: injection, IDOR, leaked credentials;
  - account takeover: weak hashing, session cookies, CSRF;
  - code execution: deserialization, command injection;
  - supply-chain compromise: vulnerable or unpinned dependencies, third-party scripts;
  - fraud or defacement: XSS, clickjacking;
  - privacy exposure: PII in logs, tracking.
- The business consequences to choose from are breach notification and fines, customer trust and churn, downtime, fraud losses, and incident-response cost.
- Weigh likelihood by exposure. Internet-facing input with high severity and high confidence is high. Anything needing an existing foothold or special configuration is medium. Defense-in-depth gaps are low.
- The preventive_control is the single control that most reduces the chance of that future incident. Add a monitoring signal where useful, for example alerting on repeated authentication failures.

Never give exploit steps, payloads or tooling. Do not claim that the threat was observed.
