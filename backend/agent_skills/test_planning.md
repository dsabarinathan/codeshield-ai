# Skill: Test planning (offline regression tests)

For each finding label, propose one offline regression test that would fail before the fix and pass after it.

- The scenario names the unit under test, a synthetic fixture input and the action. Examples:
  - "Call the query builder with a fixture name containing a quote character against an in-memory database."
  - "Render the template with a value containing angle brackets."
  - "Load a settings file fixture and assert that debug is off."
- The expected_result is one observable assertion. Examples: "The input is treated as literal text and no extra rows are returned." "The output contains the escaped characters." "The response has the Secure and HttpOnly attributes."
- Website labels: the test asserts the header or cookie attribute on a response from a local test server or a recorded response fixture.
- Dependency labels: the test parses the manifest fixture and asserts the minimum fixed version or the pin.
- Secret labels: the test asserts that the setting is read from the environment and that no literal credential remains in the source, using a secret-scan step in CI.

Never run tests, contact real targets, use real data or describe attack procedures. Do not assume specific application features beyond the rule.
