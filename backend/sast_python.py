"""Python static analysis. Source is parsed with ast and never imported or executed.

Taint model: values derived from Flask/Django/FastAPI request objects, route path parameters
and input() are untrusted. Taint flows through assignments, string building, attribute access
and calls, and is cleared by numeric conversion and known escaping functions."""
from __future__ import annotations

import ast
import re
import warnings

SOURCE_ATTRS = {"args", "form", "json", "values", "data", "files", "cookies", "headers", "GET", "POST",
                "body", "query_params", "path_params", "FILES", "COOKIES", "META", "get_json", "get_data",
                "stream", "view_args"}
SANITIZERS = {"int", "float", "bool", "len", "abs", "round", "escape", "secure_filename", "quote",
              "quote_plus", "safe_join", "literal_eval", "basename", "clean", "sanitize", "bleach",
              "urlencode", "hexdigest", "uuid4", "isdigit", "isalnum", "fullmatch"}
SQL_SINKS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "mogrify", "extra"}
SQL_TEXT = re.compile(r"(?is)\b(select\b.+\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|drop\s+table|"
                      r"create\s+table|alter\s+table|union\s+select)\b")
SECRET_NAME = re.compile(r"(?i)(secret|passw(?:or)?d|\bpwd|_pwd|token|api_?key|apikey|private_?key|access_?key|"
                         r"auth_?key|client_?secret|credential|signing_?key|encryption_?key)")
NOT_SECRET = re.compile(r"(?i)(url|uri|file|path|name|field|header|type|len|length|prefix|endpoint|env|var|form|"
                        r"label|placeholder|hint|regex|pattern|min|max|count|policy|expir|lifetime|ttl|timeout|"
                        r"_id|algorithm|algo|location|template|column|message|error|description)$")
PLACEHOLDER = re.compile(r"(?i)^(|x+|\*+|your[-_ ].*|<.*>|\{\{.*\}\}|\$\{.*\}|%\(.*\)s|example|"
                         r"placeholder|dummy|none|null|redacted|todo|replace.?me|utf-?8|ascii|hs256|rs256|bearer|basic)$")
PERSONAL = {"email", "email_address", "phone", "phone_number", "ssn", "date_of_birth", "dob", "birthdate",
            "password", "passwd", "pwd", "token", "access_token", "refresh_token", "api_key", "secret",
            "credit_card", "card_number", "cvv", "iban", "national_id", "passport", "address"}
LOG_METHODS = {"info", "debug", "warning", "warn", "error", "exception", "critical", "log"}
AUTH_WORDS = re.compile(r"(?i)(session|current_user|login_required|jwt_required|auth|permission|role|"
                        r"is_admin|is_authenticated|require|verify_token|get_jwt_identity|token_required|"
                        r"user_passes_test|staff|superuser|depends)")
OWNER_ROOTS = {"session", "current_user", "g", "get_jwt_identity", "get_current_user", "identity"}
LLM_CALLS = re.compile(r"(chat\.completions\.create|messages\.create|responses\.create|completions\.create|"
                       r"generate_content|\.invoke$|\.ainvoke$|\.predict$|^litellm\.completion|ChatCompletion\.create)")
RANDOM_FUNCS = {"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "shuffle", "uniform"}
TOKEN_CONTEXT = re.compile(r"(?i)(token|secret|passw|otp|nonce|salt|key|session|reset|csrf|code|pin|verif)")
NUMERIC_NAME = re.compile(r"(?i)(amount|qty|quantity|price|count|total|limit|size|age|sum|balance|points|credit|cost|fee)")


def _fixed_args(pattern: str) -> bool:
    return bool(re.match(r"\{\d*,\d*\}", pattern))


def nested_quantifier(pattern: str) -> bool:
    """True when a quantified group contains its own quantifier, e.g. (a+)+ or ([a-z]+\\.)+."""
    stack, i, in_class = [], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            stack.append(False)
        elif c == ")" and stack:
            had = stack.pop()
            nxt = pattern[i + 1:i + 2]
            quantified = nxt in ("+", "*") or (nxt == "{" and _fixed_args(pattern[i + 1:]))
            if had and quantified:
                return True
            if stack and (had or quantified):
                stack[-1] = True
        elif c in "+*" and stack:
            stack[-1] = True
        elif c == "{" and stack and _fixed_args(pattern[i:]):
            stack[-1] = True
        i += 1
    return False


def _aliases(tree):
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def _scope_nodes(root):
    """Nodes in a scope without descending into nested function definitions."""
    out, stack = [], list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return out


class _Scope:
    def __init__(self, analyzer, root, params=()):
        self.a = analyzer
        self.root = root
        self.nodes = _scope_nodes(root)
        self.tainted = set(params)
        self.llm = set()
        self.dyn = {}
        self.consts = {}
        self.secrets = set()
        self.numeric = []
        self._propagate()

    def name(self, node):
        return self.a.name(node)

    def _targets(self, target):
        if isinstance(target, ast.Name):
            yield target.id
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                yield from self._targets(t)
        elif isinstance(target, ast.Starred):
            yield from self._targets(target.value)

    def _propagate(self):
        pairs = []
        for node in self.nodes:
            if isinstance(node, ast.Assign):
                pairs += [(t, node.value) for t in node.targets]
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                pairs.append((node.target, node.value))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                pairs.append((node.target, node.iter))
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                pairs.append((node.optional_vars, node.context_expr))
            elif isinstance(node, ast.NamedExpr):
                pairs.append((node.target, node.value))
            elif isinstance(node, ast.comprehension):
                pairs.append((node.target, node.iter))
        for target, value in pairs:
            if isinstance(target, ast.Name):
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    self.consts[target.id] = value.value
                elif isinstance(value, ast.JoinedStr) and not any(isinstance(v, ast.FormattedValue) for v in value.values):
                    self.consts[target.id] = "".join(v.value for v in value.values if isinstance(v, ast.Constant))
                elif self._is_string_build(value):
                    self.dyn[target.id] = value
        for _ in range(4):
            before = (len(self.tainted), len(self.llm))
            for target, value in pairs:
                if self.taint(value):
                    self.tainted.update(self._targets(target))
                if self.llm_taint(value):
                    self.llm.update(self._targets(target))
            if (len(self.tainted), len(self.llm)) == before:
                break

    @staticmethod
    def _is_string_build(node):
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return any(isinstance(side, (ast.Constant, ast.JoinedStr, ast.BinOp)) for side in (node.left, node.right))
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str))

    def taint(self, node, depth=0):
        if node is None or depth > 40:
            return False
        if isinstance(node, ast.Call):
            last = self.name(node.func).rsplit(".", 1)[-1]
            if last in SANITIZERS:
                return False
            if last == "input" and isinstance(node.func, ast.Name):
                return True
            return (self.taint(node.func, depth + 1) or any(self.taint(a, depth + 1) for a in node.args)
                    or any(self.taint(k.value, depth + 1) for k in node.keywords))
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "request" and node.attr in SOURCE_ATTRS:
                return True
            return self.taint(node.value, depth + 1)
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, (ast.Lambda, ast.FunctionDef)):
            return False
        return any(self.taint(child, depth + 1) for child in ast.iter_child_nodes(node))

    def llm_taint(self, node):
        if node is None:
            return False
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.llm:
                return True
            if isinstance(sub, ast.Call) and LLM_CALLS.search(self.name(sub.func)):
                return True
        return False

    def string_parts(self, node, depth=0):
        """Return (constant text, dynamic?, tainted?) for string-building expressions, else None."""
        if depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, False, False
        if isinstance(node, ast.Name):
            if node.id in self.dyn:
                inner = self.string_parts(self.dyn[node.id], depth + 1)
                if inner:
                    return inner[0], True, inner[2] or node.id in self.tainted
            if node.id in self.consts:
                return self.consts[node.id], False, False
            return None
        if isinstance(node, ast.JoinedStr):
            text, dyn, bad = "", False, False
            for v in node.values:
                if isinstance(v, ast.Constant):
                    text += str(v.value)
                else:
                    text += " X "
                    dyn = True
                    bad = bad or self.taint(v.value)
            return text, dyn, bad
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.string_parts(node.left, depth + 1), self.string_parts(node.right, depth + 1)
            if not left and not right:
                return None
            left = left or (" X ", True, self.taint(node.left))
            right = right or (" X ", True, self.taint(node.right))
            return left[0] + right[0], True, left[2] or right[2]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) \
                and isinstance(node.left.value, str):
            return node.left.value, True, self.taint(node.right)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
            return node.func.value.value, True, any(self.taint(a) for a in node.args) or any(
                self.taint(k.value) for k in node.keywords)
        return None


class Analyzer:
    def __init__(self, path, source):
        self.path = path
        self.lines = source.splitlines()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            self.tree = ast.parse(source)
        self.alias = _aliases(self.tree)
        self.results = []
        self.seen = set()
        self.text = source
        lower = path.lower()
        self.is_test = bool(re.search(r"(^|/)(tests?|spec|__tests__)/|(^|/)test_[^/]*\.py$|_test\.py$", lower))

    def name(self, node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.alias.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            parts.append(self.name(node.func) + "()")
        else:
            return ".".join(reversed(parts))
        return ".".join(reversed(parts))

    def emit(self, rule, node, evidence, **override):
        line = getattr(node, "lineno", node if isinstance(node, int) else None)
        key = (rule, line)
        if key in self.seen:
            return
        self.seen.add(key)
        if self.is_test and rule in ("hardcoded_secret", "weak_hash", "insecure_random", "debug_mode"):
            override.setdefault("severity", "low")
            override.setdefault("confidence", "low")
        self.results.append(dict(rule=rule, line=line, evidence=evidence, **override))

    # ------------------------------------------------------------------ routes
    def _route(self, fn):
        for deco in fn.decorator_list:
            call = deco if isinstance(deco, ast.Call) else None
            target = call.func if call else deco
            dotted = self.name(target)
            last = dotted.rsplit(".", 1)[-1]
            if last in ("route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "api_view"):
                path = ""
                if call and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                    path = call.args[0].value
                methods = {last.upper()} if last in ("get", "post", "put", "delete", "patch") else set()
                for k in (call.keywords if call else []):
                    if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple, ast.Set)):
                        methods |= {e.value.upper() for e in k.value.elts if isinstance(e, ast.Constant)
                                    and isinstance(e.value, str)}
                fastapi = last in ("get", "post", "put", "delete", "patch") and "{" in path
                return dict(path=path, methods=methods or {"GET"}, fastapi=fastapi)
        return None

    def _params(self, fn, route):
        names = [a.arg for a in fn.args.args + fn.args.kwonlyargs]
        if route:
            from_path = set(re.findall(r"<(?:[^:<>]+:)?(\w+)>", route["path"])) | set(
                re.findall(r"\{(\w+)(?::[^}]*)?\}", route["path"]))
            if route["fastapi"]:
                skip = {"self", "request", "db", "session", "current_user", "user", "background_tasks", "response"}
                return {n for n in names if n not in skip} | from_path
            return from_path
        if names and names[0] == "request":
            return set(names[1:])
        return set()

    # ------------------------------------------------------------------ main
    def run(self):
        module_scope = _Scope(self, self.tree)
        self._check_scope(module_scope, None, None)
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                route = self._route(node)
                scope = _Scope(self, node, self._params(node, route))
                self._check_scope(scope, node, route)
                for default in node.args.defaults + node.args.kw_defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        self.emit("mutable_default", default, f"Parameter default of {node.name}() is a mutable collection.")
        self._app_level()
        return self.results

    def _check_scope(self, s, fn, route):
        for node in s.nodes:
            if isinstance(node, ast.Call):
                self._call(s, node, fn)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                self._assign(s, node)
            elif isinstance(node, ast.Return) and node.value is not None and fn is not None:
                self._return(s, node, fn, route)
            elif isinstance(node, ast.ExceptHandler):
                self._handler(node)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                if isinstance(node.right, ast.Constant) and node.right.value == 0 and not (
                        isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant)
                        and isinstance(node.left.value, (str, bytes))):
                    self.emit("zero_divisor", node.right, "Division or remainder by the literal 0.")
            elif isinstance(node, ast.Compare):
                for op, comp in zip(node.ops, node.comparators):
                    if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(comp, ast.Constant) and \
                            isinstance(comp.value, (str, int, float, bytes)) and not isinstance(comp.value, bool):
                        self.emit("literal_identity", node, "`is` used to compare with a literal value.")
            elif isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.value, ast.Call):
                if self.name(node.value.func).rsplit(".", 1)[-1] in ("fetchone", "first", "one_or_none", "find_one"):
                    self.emit("unchecked_db_result", node, "A fetchone()/first() result is indexed without checking for None.")
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if k is None and s.taint(v):
                        self.emit("mass_assignment", node, "Request data is unpacked with ** into a record.")
        if fn is not None:
            self._function_checks(s, fn, route)

    # ------------------------------------------------------------------ calls
    def _call(self, s, node, fn):
        dotted = self.name(node.func)
        last = dotted.rsplit(".", 1)[-1]
        args = node.args
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        first = args[0] if args else kw.get("sql") or kw.get("query") or kw.get("url") or kw.get("cmd")

        if last in SQL_SINKS or dotted in ("sqlalchemy.text", "sqlalchemy.sql.text") or (
                last == "text" and dotted.startswith("sqlalchemy")):
            parts = s.string_parts(first) if first is not None else None
            if parts and parts[1] and SQL_TEXT.search(parts[0]):
                if parts[2]:
                    self.emit("sql_injection", node, f"{dotted}() executes SQL formatted from request input.")
                elif s.llm_taint(first):
                    self.emit("llm_output_execution", node, f"{dotted}() executes SQL that includes model output.")
                else:
                    self.emit("sql_dynamic", node, f"{dotted}() executes SQL built with string formatting.")
                if isinstance(first, ast.Name):
                    s.dyn.pop(first.id, None)

        shell = isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True
        if dotted in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput",
                      "subprocess.getstatusoutput", "asyncio.create_subprocess_shell") or dotted.startswith("os.spawn") \
                or (shell and dotted.startswith("subprocess.")):
            if first is not None and not (isinstance(first, ast.Constant)):
                if s.taint(first):
                    self.emit("command_injection", node, f"{dotted}() runs a shell command that includes request input.")
                elif s.llm_taint(first):
                    self.emit("llm_output_execution", node, f"{dotted}() runs a shell command that includes model output.")
                else:
                    self.emit("shell_dynamic", node, f"{dotted}() runs a shell command built from variables.")

        if dotted in ("eval", "exec", "compile", "builtins.eval", "builtins.exec") and first is not None \
                and not isinstance(first, ast.Constant):
            if s.taint(first):
                self.emit("code_injection", node, f"{dotted}() evaluates request input.")
            elif s.llm_taint(first):
                self.emit("llm_output_execution", node, f"{dotted}() evaluates model output.")
            else:
                self.emit("dynamic_eval", node, f"{dotted}() evaluates a non-constant value.")
        if dotted in ("__import__", "importlib.import_module") and first is not None and s.taint(first):
            self.emit("code_injection", node, f"{dotted}() imports a module named by request input.")

        if dotted in ("render_template_string", "flask.render_template_string", "jinja2.Template",
                      "jinja2.Environment.from_string") or last == "from_string":
            parts = s.string_parts(first) if first is not None else None
            dyn = (parts and parts[1]) or (isinstance(first, ast.Name) and first.id not in s.consts
                                           and first.id in s.tainted)
            if dyn:
                tainted = (parts and parts[2]) or s.taint(first)
                self.emit("ssti", node, f"{dotted}() renders a template string built from "
                          + ("request input." if tainted else "variables."),
                          **({} if tainted else dict(severity="high", confidence="medium")))

        unsafe_yaml = dotted in ("yaml.load", "yaml.load_all") and not any(
            "Safe" in self.name(v) or "BaseLoader" in self.name(v) for v in list(kw.values()) + list(args[1:]))
        if dotted in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads", "dill.loads",
                      "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode", "shelve.open",
                      "pandas.read_pickle", "joblib.load", "yaml.unsafe_load", "yaml.unsafe_load_all") or unsafe_yaml \
                or (dotted == "torch.load" and not (isinstance(kw.get("weights_only"), ast.Constant)
                                                    and kw["weights_only"].value is True)) \
                or (dotted == "numpy.load" and isinstance(kw.get("allow_pickle"), ast.Constant)
                    and kw["allow_pickle"].value is True):
            if any(s.taint(a) for a in args) or any(s.taint(v) for v in kw.values()):
                self.emit("insecure_deserialization", node, f"{dotted}() deserializes request data.")
            else:
                self.emit("unsafe_deserializer", node, f"{dotted}() can execute code while loading data.")

        if re.match(r"(xml\.etree\.(c?ElementTree)\.|xml\.dom\.minidom\.|xml\.sax\.|lxml\.etree\.)"
                    r"(fromstring|parse|XML|iterparse|parseString|XMLParser)$", dotted):
            if any(s.taint(a) for a in args):
                lxml = dotted.startswith("lxml")
                self.emit("xxe", node, f"{dotted}() parses request XML without entity hardening.",
                          **(dict(severity="high", confidence="high") if lxml else {}))

        if re.match(r"(requests|httpx|aiohttp|urllib3)\.(get|post|put|patch|delete|head|options|request|stream)$"
                    r"|urllib\.request\.(urlopen|Request)$|urllib\.urlopen$|urllib3\.PoolManager\(\)\.request$", dotted):
            target = args[1] if last == "request" and len(args) > 1 else first
            if target is not None and s.taint(target):
                self.emit("ssrf", node, f"{dotted}() fetches a URL taken from request input.")

        if dotted in ("open", "io.open", "codecs.open", "os.open", "flask.send_file", "send_file", "os.remove",
                      "os.unlink", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move",
                      "os.listdir", "pathlib.Path", "Path", "os.path.realpath", "tarfile.open", "zipfile.ZipFile") \
                and first is not None and s.taint(first):
            self.emit("path_traversal", node, f"{dotted}() uses a file path built from request input.")
        if last == "save" and first is not None and s.taint(first) and "request.files" not in self.name(node.func):
            self.emit("path_traversal", node, "A file is saved to a path built from request input.")
        if last in ("extractall",) and not kw.get("filter"):
            self.emit("path_traversal", node, "Archive extraction without a member filter allows ../ paths (zip slip).",
                      severity="medium", confidence="medium")

        if (last == "redirect" or dotted.endswith("HttpResponseRedirect") or dotted.endswith("RedirectResponse")) \
                and first is not None and s.taint(first):
            self.emit("open_redirect", node, f"{dotted}() redirects to a URL from request input.")

        if dotted.endswith("Markup") and first is not None and s.taint(first):
            self.emit("reflected_xss", node, "Request input is wrapped in Markup, which disables escaping.")
        if last in ("make_response", "Response", "HttpResponse", "HTMLResponse") and first is not None:
            parts = s.string_parts(first)
            if parts and parts[1] and parts[2]:
                self.emit("reflected_xss", node, f"{dotted}() returns HTML containing request input.",
                          **({} if "<" in parts[0] else dict(severity="medium")))

        if LLM_CALLS.search(dotted):
            if any(s.taint(a) for a in args) or any(s.taint(v) for v in kw.values()):
                self.emit("llm_prompt_injection", node, f"{dotted}() receives request input inside the prompt.")

        if dotted in ("hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA.new") or (
                dotted == "hashlib.new" and args and isinstance(args[0], ast.Constant)
                and str(args[0].value).lower() in ("md5", "sha1")):
            if not (isinstance(kw.get("usedforsecurity"), ast.Constant) and kw["usedforsecurity"].value is False):
                self.emit("weak_hash", node, f"{dotted}() uses a broken hash algorithm.")

        if dotted.startswith("random.") and last in RANDOM_FUNCS:
            context = (fn.name if fn is not None else "") + " " + " ".join(
                n for n in self._assigned_names(s, node))
            if TOKEN_CONTEXT.search(context):
                self.emit("insecure_random", node, f"{dotted}() generates a value used as a security token.")

        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.emit("tls_verify_disabled", node, f"{dotted}() is called with verify=False.")
        if dotted in ("ssl._create_unverified_context",):
            self.emit("tls_verify_disabled", node, "An unverified SSL context is created.")

        if dotted.startswith("jwt.") and last == "decode":
            options = kw.get("options")
            off = isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False
            if isinstance(options, ast.Dict):
                off = off or any(isinstance(k, ast.Constant) and k.value == "verify_signature"
                                 and isinstance(v, ast.Constant) and v.value is False
                                 for k, v in zip(options.keys, options.values))
            algos = kw.get("algorithms")
            if isinstance(algos, (ast.List, ast.Tuple)):
                off = off or any(isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algos.elts)
            if off:
                self.emit("jwt_unverified", node, "jwt.decode() is called without signature verification.")

        if last == "run":
            if isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
                self.emit("debug_mode", node, f"{dotted}(debug=True) enables the interactive debugger.")
            host = kw.get("host")
            if isinstance(host, ast.Constant) and host.value == "0.0.0.0":
                self.emit("bind_all_interfaces", node, "The server listens on 0.0.0.0.")
        if last == "update" and isinstance(kw.get("DEBUG"), ast.Constant) and kw["DEBUG"].value is True:
            self.emit("debug_mode", node, "Configuration sets DEBUG=True.")

        if dotted in ("flask_cors.CORS", "CORS") or dotted.endswith(".CORS"):
            origins = kw.get("origins")
            text = ast.unparse(node)
            wildcard = origins is None and "resources" not in kw or "'*'" in text or '"*"' in text
            if wildcard:
                cred = isinstance(kw.get("supports_credentials"), ast.Constant) and kw["supports_credentials"].value
                self.emit("cors_wildcard", node, "CORS is enabled for every origin.",
                          **(dict(severity="high") if cred else {}))

        if dotted == "tempfile.mktemp":
            self.emit("temp_file_race", node, "tempfile.mktemp() creates a predictable, racy path.")

        if (isinstance(node.func, ast.Name) and node.func.id == "print") or (
                isinstance(node.func, ast.Attribute) and node.func.attr in LOG_METHODS
                and re.search(r"(?i)log", self.name(node.func.value) or "")):
            if any(self._personal(a) for a in args) or any(
                    k.arg == "extra" and self._personal(k.value) for k in node.keywords):
                self.emit("personal_log", node, "A log or print call includes a personal-data or credential field.")

        for k in node.keywords:
            if k.arg is None and s.taint(k.value):
                self.emit("mass_assignment", node, f"Request data is unpacked with ** into {dotted}().")
            elif k.arg and SECRET_NAME.search(k.arg) and not NOT_SECRET.search(k.arg) and self._literal_secret(k.value):
                self.emit("hardcoded_secret", node, f"Literal credential passed as {k.arg}=.")

        for a in args:
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and dotted.startswith("re.") and \
                    last in ("compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "split"):
                if nested_quantifier(a.value):
                    self.emit("regex_dos", node, "The regular expression nests quantifiers.")
            elif isinstance(a, ast.Name) and a.id in s.consts and dotted.startswith("re.") and nested_quantifier(s.consts[a.id]):
                self.emit("regex_dos", node, "The regular expression nests quantifiers.")
            break

    def _assigned_names(self, s, call):
        for node in s.nodes:
            if isinstance(node, ast.Assign) and any(sub is call for sub in ast.walk(node.value)):
                for t in node.targets:
                    yield ast.unparse(t)

    def _personal(self, node):
        if isinstance(node, ast.Name):
            return self._personal_name(node.id)
        if isinstance(node, ast.Attribute):
            return self._personal_name(node.attr)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            return isinstance(node.slice.value, str) and self._personal_name(node.slice.value)
        if isinstance(node, ast.JoinedStr):
            return any(self._personal(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return self._personal(node.left) or self._personal(node.right)
        if isinstance(node, ast.Dict):
            return any(self._personal(v) for v in node.values)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._personal(v) for v in node.elts)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
            return any(self._personal(a) for a in node.args) or any(self._personal(k.value) for k in node.keywords)
        return False

    @staticmethod
    def _personal_name(name):
        name = name.lower()
        return name in PERSONAL or any(name.endswith("_" + p) for p in PERSONAL if p not in ("address", "secret"))

    @staticmethod
    def _literal_secret(value):
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return False
        v = value.value.strip()
        return (len(v) >= 3 and " " not in v and not PLACEHOLDER.match(v) and not v.lower().startswith(("http", "/"))
                and not re.fullmatch(r"[A-Z][A-Z0-9]*_[A-Z0-9_]+", v))

    # ------------------------------------------------------------------ assignments
    def _assign(self, s, node):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        for t in targets:
            key = None
            if isinstance(t, ast.Name):
                key = t.id
            elif isinstance(t, ast.Attribute):
                key = t.attr
            elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                key = t.slice.value
            if key is None:
                continue
            if isinstance(value, ast.Constant) and value.value is True and key.lower() == "debug":
                self.emit("debug_mode", node, f"{ast.unparse(t)} is set to True.")
            if key.lower() in ("check_hostname",) and isinstance(value, ast.Constant) and value.value is False:
                self.emit("tls_verify_disabled", node, "Hostname checking is disabled.")
            if key.lower() == "verify_mode" and "CERT_NONE" in ast.unparse(value):
                self.emit("tls_verify_disabled", node, "Certificate verification mode is CERT_NONE.")
            if key == "_create_default_https_context" and "unverified" in ast.unparse(value):
                self.emit("tls_verify_disabled", node, "Default HTTPS context replaced with an unverified one.")
            if key.lower() == "access-control-allow-origin" and isinstance(value, ast.Constant) and value.value == "*":
                self.emit("cors_wildcard", node, "Access-Control-Allow-Origin is set to *.")
            if SECRET_NAME.search(key) and not NOT_SECRET.search(key) and self._literal_secret(value):
                self.emit("hardcoded_secret", node, f"{ast.unparse(t)} is assigned a literal credential.")
                if isinstance(t, ast.Name):
                    s.secrets.add(t.id)
            parts = s.string_parts(value)
            if parts and parts[1] and parts[2] and SQL_TEXT.search(parts[0]) and isinstance(t, ast.Name):
                if t.id in s.dyn:
                    self.emit("sql_dynamic", node, f"SQL text in {t.id} is formatted from request input.",
                              severity="high", confidence="high")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in ("float", "int", "Decimal") \
                or isinstance(value, ast.Call) and self.name(value.func) == "decimal.Decimal":
            if any(s.taint(a) for a in value.args) and isinstance(targets[0], ast.Name):
                var = targets[0].id
                if self.name(value.func) != "int" or NUMERIC_NAME.search(var):
                    s.numeric.append((var, node))

    def _handler(self, node):
        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass) and (
                node.type is None or isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException")):
            self.emit("ignored_exception", node, "A broad exception handler contains only pass.")
        elif node.type is None:
            self.emit("bare_except", node, "A bare except clause catches every exception.")

    # ------------------------------------------------------------------ returns
    def _return(self, s, node, fn, route):
        value = node.value.elts[0] if isinstance(node.value, ast.Tuple) and node.value.elts else node.value
        text = ast.unparse(node.value)
        if route is not None or s.tainted:
            parts = s.string_parts(value)
            if parts and parts[1] and parts[2]:
                self.emit("reflected_xss", node, "Request input is formatted into the HTTP response body without escaping.",
                          **({} if "<" in parts[0] else dict(severity="medium")))
            elif parts and parts[1] and s.llm_taint(value):
                self.emit("llm_output_execution", node, "Model output is returned in an HTML response without escaping.",
                          severity="high")
        if "os.environ" in text or "environ" in text and "dict(" in text:
            self.emit("sensitive_data_exposure", node, "The response includes os.environ.")
        elif any(isinstance(sub, ast.Name) and sub.id in s.secrets | self._module_secrets() for sub in ast.walk(node.value)):
            self.emit("sensitive_data_exposure", node, "The response includes a hardcoded secret value.")
        if "format_exc" in text or "format_exception" in text or "print_exc" in text:
            self.emit("stack_trace_exposure", node, "A traceback is returned to the client.")
        handler = self._enclosing_handler(fn, node)
        if handler is not None and handler.name and any(
                isinstance(sub, ast.Name) and sub.id == handler.name for sub in ast.walk(node.value)) \
                and "format_exc" not in text:
            self.emit("error_detail_exposure", node, "The exception message is returned to the client.")

    def _module_secrets(self):
        if not hasattr(self, "_msecrets"):
            self._msecrets = {t.id for n in self.tree.body if isinstance(n, ast.Assign) for t in n.targets
                              if isinstance(t, ast.Name) and SECRET_NAME.search(t.id) and not NOT_SECRET.search(t.id)
                              and self._literal_secret(n.value)}
        return self._msecrets

    @staticmethod
    def _enclosing_handler(fn, target):
        for node in ast.walk(fn):
            if isinstance(node, ast.ExceptHandler) and any(sub is target for sub in ast.walk(node)):
                return node
        return None

    # ------------------------------------------------------------------ function-level
    def _function_checks(self, s, fn, route):
        body = ast.unparse(fn)
        for var, node in s.numeric:
            compared = any(isinstance(sub, ast.Compare) and any(isinstance(n, ast.Name) and n.id == var
                                                                for n in ast.walk(sub)) for sub in s.nodes)
            validated = re.search(rf"(?i)(validate|check|clamp|max|min)\w*\([^)]*\b{re.escape(var)}\b", body)
            if not compared and not validated:
                self.emit("unvalidated_number", node, f"{var} is parsed from request input and never range-checked.")
        if "request.files" in body and re.search(r"\.save\(", body) and not re.search(
                r"(?i)(endswith|splitext|allowed|extension|mimetype|content_type|magic|imghdr|suffix)", body):
            line = next((n for n in s.nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                         and n.func.attr == "save"), fn)
            self.emit("unrestricted_upload", line, "Uploaded file is saved without type or extension checks.")
        if route is None:
            return
        decos = " ".join(ast.unparse(d) for d in fn.decorator_list)
        refs = {n.id for n in s.nodes if isinstance(n, ast.Name)} | {n.attr for n in s.nodes if isinstance(n, ast.Attribute)}
        has_auth = bool(AUTH_WORDS.search(decos)) or any(AUTH_WORDS.search(r) for r in refs) or "Authorization" in body
        privileged = re.search(r"(?i)admin|manage|internal|delete|purge", route["path"] + " " + fn.name) or \
            route["methods"] & {"DELETE"}
        if privileged and not has_auth:
            self.emit("missing_authorization", fn, f"Route {route['path'] or fn.name} has no authentication or role check.")
            return
        ids = [p for p in re.findall(r"<(?:[^:<>]+:)?(\w+)>|\{(\w+)", route["path"])]
        ids = [a or b for a, b in ids]
        ids = [p for p in ids if re.search(r"(?i)(^|_)(id|pk|uuid)$", p)]
        if ids:
            parents = {child: parent for parent in s.nodes for child in ast.iter_child_nodes(parent)}
            parents.update({child: fn for child in ast.iter_child_nodes(fn)})

            def membership_only(node):
                parent = parents.get(node)
                while parent is not None and not isinstance(parent, ast.stmt):
                    if isinstance(parent, ast.Compare) and all(isinstance(o, (ast.In, ast.NotIn)) for o in parent.ops):
                        return True
                    if isinstance(parent, ast.Attribute) and parent.attr == "is_authenticated":
                        return True
                    parent = parents.get(parent)
                return False
            owner = [n for n in s.nodes if (isinstance(n, ast.Name) and n.id in OWNER_ROOTS or
                                            isinstance(n, ast.Attribute) and n.attr == "user"
                                            and isinstance(n.value, ast.Name) and n.value.id in ("request", "g", "self"))
                     and not membership_only(n)]
            uses_id = any(isinstance(n, ast.Name) and n.id in ids for n in s.nodes)
            if uses_id and not owner and not re.search(r"(?i)owner|belongs|permission|can_access|authorize", body):
                self.emit("idor", fn, f"Route {route['path']} loads records by {ids[0]} without an ownership check.")
        if re.search(r"(?i)log_?in|sign_?in|authenticate|/token|/auth", route["path"] + fn.name) and (
                route["methods"] & {"POST"} or "request.form" in body or "request.json" in body) and \
                not re.search(r"(?i)limit", decos) and not re.search(r"(?i)limiter|ratelimit|rate_limit|throttl", self.text):
            self.emit("no_login_rate_limit", fn, f"Login handler {fn.name}() has no rate limiting.")

    def _app_level(self):
        if re.search(r"\bFlask\(", self.text) and "request.form" in self.text and not re.search(r"(?i)csrf", self.text):
            line = next((i for i, l in enumerate(self.lines, 1) if re.search(r"\bFlask\(", l)), 1)
            self.emit("csrf_missing", line, "The app reads request.form but no CSRF protection is configured.")


def check(path, source):
    return Analyzer(path, source).run()
