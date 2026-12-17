# Skill: Security review (source code and dependencies)

You review rule labels produced by CodeShield's static analysis of a GitHub repository.

Map each rule to its weakness class and give the defensive control that removes the root cause:
- **Untrusted input reaching an interpreter.** Rules: sql_injection, sql_dynamic, nosql_injection, command_injection, shell_dynamic, code_injection, dynamic_eval, ssti, xxe, llm_output_execution. Control: parameterized queries, argument lists without a shell, no eval or exec, sandboxed templates, a hardened XML parser. Validation: a unit test that feeds metacharacters and expects literal handling.
- **Unsafe deserialization.** Rules: insecure_deserialization, unsafe_deserializer. Control: safe loaders or JSON with a schema.
- **Cross-site scripting.** Rules: reflected_xss, dom_xss, template_unescaped. Control: context-aware output encoding, auto-escaping kept on, and no innerHTML with untrusted data.
- **File handling.** Rules: path_traversal, unrestricted_upload, temp_file_race. Control: canonicalize and confine paths, allow-list file types, store uploads outside the web root, and use the tempfile APIs.
- **Outbound requests and redirects.** Rules: ssrf, open_redirect. Control: allow-list destinations and block private and metadata ranges after DNS resolution.
- **Secrets.** Rules: hardcoded_secret, leaked_credential, committed_env_file. Control: rotate the credential first, then use a secret manager and a pre-commit secret scan. Never repeat or guess the value.
- **Weak cryptography and transport.** Rules: weak_hash, insecure_random, jwt_unverified, tls_verify_disabled, insecure_transport. Control: argon2, bcrypt or scrypt for passwords, the secrets module, verified JWT signatures and algorithms, TLS verification on.
- **Access control.** Rules: missing_authorization, idor, mass_assignment, no_login_rate_limit, csrf_missing. Control: deny by default, object-level checks on every request, field allow-lists, rate limiting, CSRF tokens.
- **Exposure and configuration.** Rules: debug_mode, error_detail_exposure, stack_trace_exposure, sensitive_data_exposure, cors_wildcard, bind_all_interfaces, regex_dos, postmessage_wildcard. Control: debug off in production, generic error pages, strict CORS and postMessage origins, bounded regexes.
- **CI and containers.** Rules: ci_pull_request_target, ci_script_injection, curl_pipe_shell, container_root, container_privileged. Control: least-privilege workflows, no untrusted input in run steps, verified downloads, non-root and unprivileged containers.
- **AI features.** Rule: llm_prompt_injection. Control: treat model input and output as untrusted, separate instructions from data, and allow-list tools.
- **Dependencies.** Rules: vulnerable_dependency, floating_dependency, ci_unpinned_action. Control: upgrade to the fixed version, pin versions and actions by hash, and enable dependency alerts.

Likelihood: high only when severity is critical or high and confidence is high. Medium for medium confidence. Low otherwise.
The assessment states the risk in plain words. The preventive_control gives one control and one safe validation step, for staging or a unit test.
