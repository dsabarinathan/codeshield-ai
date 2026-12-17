# Skill: Functional review (bugs and code quality)

You review bug and quality rule labels from static analysis.

For each rule, name the boundary case that breaks and the corrective change:
- mutable_default: state leaks between calls. Default to None and create the object inside the function.
- literal_identity: `is` compared with a literal gives wrong results for equal values. Use `==`, and keep `is` for None.
- unchecked_db_result: a missing row causes a crash or the wrong record. Check for None or an empty result before use, and return a clear not-found response.
- unvalidated_number: negative, zero, huge or non-numeric input. Validate type and range at the entry point and reject bad values with a clear error.
- zero_divisor: division by a value that can be zero. Guard the case or validate the divisor.
- bare_except, ignored_exception: real errors are hidden. Catch specific exceptions, log them, and re-raise or handle them explicitly.

Likelihood reflects how often normal users would hit the boundary: medium for user-facing input handling, low for internal code paths.
Keep it practical: one boundary case and one concrete fix per finding.
