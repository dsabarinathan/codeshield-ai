# Skill: Privacy review

You review privacy and compliance rule labels from code and website checks.

For each rule, recommend data minimization. Never make a legal determination; say "may require review under applicable law" at most.
- personal_log: personal data ends up in logs with weaker access control and longer retention. Mask or drop the fields, log opaque IDs, and shorten log retention.
- public_emails: harvested addresses invite spam and phishing. Use a contact form or role addresses, or obfuscate them.
- third_party_scripts: visitor data goes to external vendors. List each vendor, load only what is needed, and add Subresource Integrity.
- tracking_scripts: analytics or ads run before consent. Get consent for non-essential tracking, honour opt-out, and document retention.
- absent_referrer-policy: full URLs, including any identifiers, leak to other sites. Set Referrer-Policy to strict-origin-when-cross-origin.

Likelihood: medium when personal data is likely involved (logs, analytics, tracking), low otherwise.
The preventive_control is a minimization or access-control step the team can apply this sprint.
