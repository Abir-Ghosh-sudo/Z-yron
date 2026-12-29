"""Non-executing, bounded source heuristics. Findings are always marked potential."""
from __future__ import annotations
import ast
import re
from dataclasses import dataclass
from zyron_api.security_testing.catalog import TECHNIQUE_BY_ID
from zyron_api.security_testing.models import Evidence, Finding, SourceFile

@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    technique_id: int
    title: str
    severity: str
    confidence: float
    pattern: re.Pattern[str]
    remediation: str

RULES: tuple[Rule, ...] = (
    Rule("ZY-SQL-001", 1, "SQL query appears to interpolate untrusted data", "high", .72,
         re.compile(r"(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"][^'\"]*%s?\s*\+)", re.I),
         "Use parameterized queries and keep SQL structure separate from user-controlled values."),
    Rule("ZY-XSS-001", 2, "HTML is assigned through an unsafe rendering sink", "high", .76,
         re.compile(r"(?:innerHTML\s*=|dangerouslySetInnerHTML\s*=)", re.I),
         "Prefer textContent or framework escaping; sanitize HTML with a maintained allowlist sanitizer when rich HTML is required."),
    Rule("ZY-SSRF-001", 4, "HTTP client appears to receive a dynamically sourced URL", "high", .61,
         re.compile(r"(?:requests|httpx|urllib)\.(?:get|post|request)\s*\(\s*(?:request\.|user_|input\b)", re.I),
         "Use a strict destination allowlist, reject private/link-local addresses after resolution, and revalidate redirects."),
    Rule("ZY-RCE-001", 5, "Dynamic code evaluation is present", "critical", .88,
         re.compile(r"\b(?:eval|exec)\s*\(", re.I),
         "Remove dynamic evaluation; use a constrained parser or explicit dispatch table."),
    Rule("ZY-PATH-001", 8, "File path may be built from request-controlled input", "high", .62,
         re.compile(r"(?:open|Path)\s*\(\s*(?:request\.|user_|input\b)", re.I),
         "Resolve paths against a fixed base directory and verify the resolved path remains beneath it."),
    Rule("ZY-LFI-001", 6, "File inclusion API may receive request-controlled paths", "high", .68,
         re.compile(r"(?:send_file|send_from_directory|include|readfile)\s*\(\s*(?:request\.|user_|input\b)", re.I),
         "Map user-visible file identifiers to fixed server-side paths; reject traversal and resolve beneath an approved directory."),
    Rule("ZY-XXE-001", 9, "XML parser configuration may permit external entities", "high", .78,
         re.compile(r"(?:resolve_entities\s*=\s*True|etree\.XMLParser\s*\()", re.I),
         "Disable entity resolution and network access; use hardened XML parser defaults."),
    Rule("ZY-NOSQL-001", 10, "NoSQL query uses operator-like user-controlled input", "high", .63,
         re.compile(r"\$where|\$regex|\$ne", re.I),
         "Validate request fields against a strict schema and construct query operators server-side."),
    Rule("ZY-CMD-001", 11, "Subprocess invocation enables shell interpretation", "critical", .86,
         re.compile(r"subprocess\.(?:run|Popen|call|check_output)\s*\([^\n]{0,240}shell\s*=\s*True", re.I),
         "Pass an argument array with shell=False and validate each argument against an allowlist."),
    Rule("ZY-SSTI-001", 12, "Template may be constructed from dynamic input", "high", .7,
         re.compile(r"(?:render_template_string|Template)\s*\(\s*(?:request\.|user_|input\b)", re.I),
         "Keep templates trusted and pass untrusted values only as escaped template data."),
    Rule("ZY-DESER-001", 13, "Unsafe object deserialization API is present", "critical", .8,
         re.compile(r"(?:pickle\.loads?|yaml\.load|marshal\.loads?)\s*\(", re.I),
         "Do not deserialize untrusted data with object constructors; use JSON or a safe schema-based format."),
    Rule("ZY-JWT-001", 21, "JWT verification may be disabled or weakly configured", "critical", .82,
         re.compile(r"(?:verify_signature\s*=\s*False|algorithms\s*=\s*\[\s*['\"]none)", re.I),
         "Pin an explicit asymmetric algorithm allowlist and validate issuer, audience, expiry and token type."),
    Rule("ZY-CORS-001", 23, "Wildcard CORS origin is configured", "medium", .8,
         re.compile(r"(?:allow_origins|Access-Control-Allow-Origin)[^\n]{0,100}['\"]\*['\"]", re.I),
         "Use an explicit origin allowlist; never combine wildcard origins with credentialed requests."),
    Rule("ZY-REDIRECT-001", 25, "Redirect destination may be request-controlled", "medium", .65,
         re.compile(r"(?:redirect|RedirectResponse)\s*\(\s*(?:request\.|next_url|return_url|url\b)", re.I),
         "Accept only relative paths or destinations matching a strict trusted-host allowlist."),
    Rule("ZY-DOMXSS-001", 31, "DOM-based XSS sink is present", "high", .76,
         re.compile(r"(?:document\.write\s*\(|location\.hash[^\n]{0,120}innerHTML)", re.I),
         "Treat URL fragments as untrusted and render them with text APIs rather than HTML sinks."),
    Rule("ZY-INFO-001", 40, "Debug or secret-like configuration may be exposed", "medium", .55,
         re.compile(r"(?:DEBUG\s*=\s*True|print\s*\([^\n]*(?:token|password|secret|api_key))", re.I),
         "Disable debug mode in production and redact credentials and tokens from logs."),
    Rule("ZY-03-001", 3, "CSRF protection appears disabled", "medium", .65,
         re.compile(r"csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False", re.I),
         "Require anti-CSRF tokens on cookie-authenticated state changes."),
    Rule("ZY-07-001", 7, "Remote include may accept an external URL", "medium", .65,
         re.compile(r"(?:include|require|readfile)\s*\(\s*['\"]?https?://", re.I),
         "Use fixed local templates; never include user-controlled remote resources."),
    Rule("ZY-14-001", 14, "Conflicting HTTP message-length headers are handled", "medium", .65,
         re.compile(r"(?:Transfer-Encoding|Content-Length)[^\n]{0,160}(?:Transfer-Encoding|Content-Length)", re.I),
         "Reject ambiguous framing at a single trusted HTTP parser."),
    Rule("ZY-15-001", 15, "Response header may contain CRLF characters", "medium", .65,
         re.compile(r"(?:set_header|add_header)\s*\([^\n]{0,180}(?:\\r|\\n|%0[ad])", re.I),
         "Reject CR and LF in all response header values."),
    Rule("ZY-16-001", 16, "Object lookup may trust a request identifier", "medium", .65,
         re.compile(r"(?:get|filter_by|find)\s*\([^\n]{0,120}(?:request\.(?:args|json)|object_id|account_id)", re.I),
         "Enforce object-level authorization using the authenticated principal."),
    Rule("ZY-17-001", 17, "Route may use a public permission guard", "medium", .65,
         re.compile(r"permission_required\s*\(\s*['\"]public", re.I),
         "Declare authorization per route and deny by default."),
    Rule("ZY-18-001", 18, "Authentication bypass flag may be enabled", "medium", .65,
         re.compile(r"(?:AUTH_DISABLED|SKIP_AUTH|BYPASS_AUTH)\s*=\s*(?:True|1)", re.I),
         "Remove bypass flags and fail closed when identity verification fails."),
    Rule("ZY-19-001", 19, "Session cookie security flag may be disabled", "medium", .65,
         re.compile(r"(?:SESSION_COOKIE_SECURE|httponly|HttpOnly)\s*=\s*False", re.I),
         "Set Secure, HttpOnly and an appropriate SameSite policy."),
    Rule("ZY-20-001", 20, "Session identifier may be reused during login", "medium", .65,
         re.compile(r"(?:login|authenticate)[^\n]{0,180}session_id\s*=", re.I),
         "Rotate session identifiers after login and privilege changes."),
    Rule("ZY-22-001", 22, "OAuth redirect URI may be request-controlled", "medium", .65,
         re.compile(r"(?:redirect_uri|callback_url)\s*=\s*request\.", re.I),
         "Require exact pre-registered redirect URI matching and PKCE."),
    Rule("ZY-24-001", 24, "Framing policy appears permissive", "medium", .65,
         re.compile(r"(?:X-Frame-Options\s*[:=]\s*['\"]?ALLOWALL|frame-ancestors\s+\*)", re.I),
         "Set a restrictive frame-ancestors policy."),
    Rule("ZY-26-001", 26, "Absolute URL may be built from Host header", "medium", .65,
         re.compile(r"(?:request\.host|HTTP_HOST)[^\n]{0,160}(?:https?://|url_for|redirect)", re.I),
         "Use a configured canonical hostname and validate allowed hosts."),
    Rule("ZY-27-001", 27, "Uploaded filename may be trusted directly", "medium", .65,
         re.compile(r"(?:save|write|open)\s*\([^\n]{0,140}(?:upload\.filename|file\.filename)", re.I),
         "Generate server-side names and store uploads outside the web root."),
    Rule("ZY-28-001", 28, "Request object may be mass-assigned to a model", "medium", .65,
         re.compile(r"(?:Model\s*\(\s*\*\*|\.update\s*\(\s*\*\*)", re.I),
         "Bind only explicitly allowed fields through input schemas."),
    Rule("ZY-29-001", 29, "Client-controlled privilege or price field is referenced", "medium", .65,
         re.compile(r"request\.(?:json|form|args)[^\n]{0,100}(?:price|amount|is_admin|role)", re.I),
         "Recalculate prices and permissions from trusted server-side state."),
    Rule("ZY-30-001", 30, "Dynamic merge may allow prototype pollution", "medium", .65,
         re.compile(r"(?:__proto__|constructor\.prototype|prototype)", re.I),
         "Reject prototype-related keys recursively and use safe merge utilities."),
    Rule("ZY-32-001", 32, "GraphQL introspection may be enabled", "medium", .65,
         re.compile(r"(?:allow_introspection|introspection)\s*=\s*True|__schema", re.I),
         "Enforce introspection policy, query depth and complexity limits."),
    Rule("ZY-33-001", 33, "API may serialize a persistence model directly", "medium", .65,
         re.compile(r"(?:model_dump|to_json|\.dict)\s*\(\s*\)", re.I),
         "Use explicit response DTOs and field-level authorization."),
    Rule("ZY-34-001", 34, "Cache behavior may depend on unkeyed proxy headers", "medium", .65,
         re.compile(r"(?:X-Forwarded-Host|X-Original-URL|X-Rewrite-URL)[^\n]{0,140}cache", re.I),
         "Define explicit cache keys and normalize trusted proxy headers."),
    Rule("ZY-35-001", 35, "Response may mark personalized data publicly cacheable", "medium", .65,
         re.compile(r"Cache-Control\s*[:=][^\n]{0,80}public", re.I),
         "Use private or no-store for personalized responses."),
    Rule("ZY-36-001", 36, "DNS record may reference a dangling hosted service", "medium", .65,
         re.compile(r"(?:CNAME|cname)\s+[^\s]+\s+[^\s]*(?:cloudfront\.net|herokuapp\.com|azurewebsites\.net|github\.io)", re.I),
         "Verify external aliases map to claimed live resources."),
    Rule("ZY-37-001", 37, "Check-then-act logic may race on shared state", "medium", .65,
         re.compile(r"if\s+.*(?:balance|quantity|available)[^\n]*:\s*\n?[^\n]{0,160}(?:update|save|decrement)", re.I),
         "Use transactions, locks, unique constraints or atomic updates."),
    Rule("ZY-38-001", 38, "Business total may trust client-controlled value", "medium", .65,
         re.compile(r"(?:total|amount|discount|shipping)\s*=\s*request\.(?:json|form|args)", re.I),
         "Derive business values from authoritative server-side state."),
    Rule("ZY-39-001", 39, "Role or privilege may be assigned from request input", "medium", .65,
         re.compile(r"(?:role|is_admin|is_staff|permissions)\s*=\s*request\.(?:json|form|args)", re.I),
         "Only trusted administrative workflows may grant privileges."),
)


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _user_controlled_expression(node: ast.expr) -> bool:
    """Recognize direct request/input-derived expressions without claiming full taint analysis."""
    if isinstance(node, ast.Name):
        return node.id.lower().startswith(("user_", "untrusted_", "external_"))
    if isinstance(node, ast.Call):
        return _call_name(node.func) in {"input", "request.args.get", "request.form.get", "request.cookies.get", "request.headers.get"}
    if isinstance(node, ast.Attribute):
        if node.attr.lower() in {"args", "form", "json", "query_params", "headers"}:
            return _call_name(node.value) in {"request", "flask.request"}
        return node.attr.lower() in {"url", "host", "path", "filename"} and _user_controlled_expression(node.value)
    if isinstance(node, ast.Subscript):
        return _user_controlled_expression(node.value)
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return any(_user_controlled_expression(child) for child in ast.iter_child_nodes(node))
    return False


def _ast_finding(source: SourceFile, node: ast.Call, technique_id: int,
                 rule_id: str, title: str, severity: str, confidence: float,
                 remediation: str) -> Finding:
    technique = TECHNIQUE_BY_ID[technique_id]
    excerpt = ast.get_source_segment(source.content, node) or _call_name(node.func)
    return Finding(
        technique_id=technique_id, technique=technique.name, rule_id=rule_id,
        title=title, severity=severity, confidence=confidence,
        evidence=Evidence(file=source.path, line=node.lineno,
                          excerpt=excerpt[:300], rule_id=rule_id),
        remediation=remediation,
    )


def _dynamic_expression(node: ast.expr) -> bool:
    """Return true for syntactically dynamic SQL/template expressions, not taint proof."""
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call):
        return _call_name(node.func).endswith(".format") or _call_name(node.func) in {"format"}
    return False


def _python_ast_findings(source: SourceFile) -> list[Finding]:
    """Inspect Python call structure only; never imports or executes project code."""
    if not source.path.endswith(".py"):
        return []
    try:
        tree = ast.parse(source.content, filename=source.path)
    except (SyntaxError, ValueError):
        return []
    found: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        leaf = name.rsplit(".", 1)[-1]
        keywords = {item.arg: item.value for item in node.keywords if item.arg}
        if name in {"graphql", "graphql_sync", "graphql_async", "graphqlcore.graphql", "graphqlcore.graphql_sync"} and len(node.args) >= 2:
            query_expr = node.args[1]
            if _user_controlled_expression(query_expr) or _dynamic_expression(query_expr):
                found.append(_ast_finding(
                    source, node, 32, "ZY-GQL-AST-001",
                    "GraphQL execution receives a dynamically constructed or request-controlled query",
                    "high", .7,
                    "Use parameterized GraphQL variables, enforce query depth and complexity limits, and authorize every resolver.",
                ))
        elif leaf == "execute" and name.rsplit(".", 1)[0].lower().endswith("schema") and node.args:
            query_expr = node.args[0]
            if _user_controlled_expression(query_expr) or _dynamic_expression(query_expr):
                found.append(_ast_finding(
                    source, node, 32, "ZY-GQL-AST-001",
                    "GraphQL schema execution receives a dynamic query document",
                    "high", .7,
                    "Use GraphQL variables, enforce query depth and complexity limits, and authorize every resolver.",
                ))
        elif leaf == "set_cookie" and any(
            isinstance(keywords.get(flag), ast.Constant) and keywords[flag].value is False
            for flag in ("secure", "httponly")
        ):
            found.append(_ast_finding(
                source, node, 19, "ZY-SESSION-AST-001",
                "Session cookie explicitly disables Secure or HttpOnly protection",
                "medium", .72,
                "Set Secure and HttpOnly on session cookies and choose a deliberate SameSite policy.",
            ))
        elif any(item.arg is None and _user_controlled_expression(item.value) for item in node.keywords):
            found.append(_ast_finding(
                source, node, 28, "ZY-MASSASSIGN-AST-001",
                "Model construction expands request-controlled fields",
                "high", .68,
                "Use an explicit allowlist/schema for writable fields; never pass an untrusted mapping directly into model construction.",
            ))
        elif leaf in {"execute", "executemany"} and node.args and _dynamic_expression(node.args[0]):
            found.append(_ast_finding(
                source, node, 1, "ZY-SQL-AST-001",
                "SQL execution receives a dynamically constructed query", "high", .72,
                "Use parameterized queries and keep SQL structure separate from user-controlled values.",
            ))
        elif leaf in {"find", "find_one", "update_one", "update_many", "delete_one", "delete_many"} and node.args and _user_controlled_expression(node.args[0]):
            found.append(_ast_finding(
                source, node, 10, "ZY-NOSQL-AST-001",
                "NoSQL query filter appears directly request-controlled", "high", .66,
                "Validate scalar fields against a strict schema; construct query operators server-side and reject client-supplied operator objects.",
            ))
        elif leaf in {"render_template_string", "Template"} and node.args and _user_controlled_expression(node.args[0]):
            found.append(_ast_finding(
                source, node, 12, "ZY-SSTI-AST-001",
                "Template source appears directly user-controlled", "high", .7,
                "Keep template source trusted; pass untrusted values only as escaped template context.",
            ))
        elif name in {"system", "popen", "os.system", "os.popen"} or (
            name in {"subprocess.run", "subprocess.Popen", "subprocess.call",
                     "subprocess.check_output", "subprocess.check_call"}
            and isinstance(keywords.get("shell"), ast.Constant)
            and keywords["shell"].value is True
        ):
            found.append(_ast_finding(
                source, node, 11, "ZY-CMD-AST-001",
                "OS command execution may enable shell interpretation", "critical", .82,
                "Avoid shell command construction; use safe library APIs or subprocess argument arrays with shell=False.",
            ))
        elif name in {"requests.get", "requests.post", "requests.request",
                      "httpx.get", "httpx.post", "httpx.request",
                      "urllib.request.urlopen"} and node.args and _user_controlled_expression(node.args[0]):
            found.append(_ast_finding(
                source, node, 4, "ZY-SSRF-AST-001",
                "HTTP client destination appears directly user-controlled", "high", .68,
                "Use a strict destination allowlist, reject private and link-local addresses after resolution, and revalidate every redirect.",
            ))
        elif name in {"yaml.load", "yaml.unsafe_load"}:
            loader = keywords.get("Loader")
            unsafe_loader = (
                name == "yaml.unsafe_load" or loader is None
                or _call_name(loader) in {"yaml.Loader", "yaml.UnsafeLoader", "Loader", "UnsafeLoader"}
            )
            if unsafe_loader:
                found.append(_ast_finding(
                    source, node, 13, "ZY-DESER-AST-001",
                    "YAML deserialization may construct arbitrary objects", "critical", .82,
                    "Use yaml.safe_load or a SafeLoader and validate the resulting data against a schema.",
                ))
        elif leaf == "XMLParser" and (
            isinstance(keywords.get("resolve_entities"), ast.Constant)
            and keywords["resolve_entities"].value is True
            or isinstance(keywords.get("load_dtd"), ast.Constant)
            and keywords["load_dtd"].value is True
        ):
            found.append(_ast_finding(
                source, node, 9, "ZY-XXE-AST-001",
                "XML parser explicitly enables external entity or DTD loading", "high", .8,
                "Disable entity and DTD loading, disable network access, and use hardened parser defaults.",
            ))
        elif leaf == "decode" and name.endswith(("jwt.decode", "jwt.api_jwt.decode")):
            options = keywords.get("options")
            algorithms = keywords.get("algorithms")
            disabled_signature = False
            if isinstance(options, ast.Dict):
                disabled_signature = any(
                    isinstance(key, ast.Constant) and key.value == "verify_signature"
                    and isinstance(value, ast.Constant) and value.value is False
                    for key, value in zip(options.keys, options.values)
                )
            none_algorithm = isinstance(algorithms, (ast.List, ast.Tuple)) and any(
                isinstance(item, ast.Constant) and str(item.value).lower() == "none"
                for item in algorithms.elts
            )
            if disabled_signature or none_algorithm:
                found.append(_ast_finding(
                    source, node, 21, "ZY-JWT-AST-001",
                    "JWT decode configuration disables or weakens signature verification", "critical", .86,
                    "Require signature verification with a pinned algorithm allowlist; validate issuer, audience, expiry and token type.",
                ))
        elif leaf in {"get", "filter_by", "find", "find_one"}:
            lookup_exprs = list(node.args[1:]) if leaf == "get" else list(node.args)
            lookup_exprs.extend(value for value in keywords.values())
            if any(_user_controlled_expression(expr) for expr in lookup_exprs):
                found.append(_ast_finding(
                    source, node, 16, "ZY-IDOR-AST-001",
                    "Database object lookup uses a request-controlled identifier", "medium", .64,
                    "Bind object lookups to the authenticated principal and enforce object-level authorization before returning data.",
                ))
        elif any(key in keywords for key in {"redirect_uri", "callback_url"}) and any(
            _user_controlled_expression(keywords[key]) for key in {"redirect_uri", "callback_url"} if key in keywords
        ):
            found.append(_ast_finding(
                source, node, 22, "ZY-OAUTH-AST-001",
                "OAuth redirect URI appears request-controlled", "high", .7,
                "Use exact pre-registered redirect URI matching and PKCE; never trust a client-supplied callback destination.",
            ))
    return found



def _python_session_fixation_findings(source: SourceFile) -> list[Finding]:
    """Flag session identifier assignment in authentication handlers without visible rotation."""
    if not source.path.endswith(".py"):
        return []
    try:
        tree = ast.parse(source.content, filename=source.path)
    except (SyntaxError, ValueError):
        return []
    findings: list[Finding] = []
    auth_names = {"login", "authenticate", "sign_in", "signin"}
    rotation_calls = {"regenerate", "rotate", "renew", "cycle_key", "new_session_id", "rotate_session"}
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or function.name.lower() not in auth_names:
            continue
        has_rotation = any(
            isinstance(node, ast.Call) and _call_name(node.func).rsplit(".", 1)[-1].lower() in rotation_calls
            for node in ast.walk(function)
        )
        if has_rotation:
            continue
        for node in ast.walk(function):
            if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned_session_id = False
            for target in targets:
                for child in ast.walk(target):
                    if isinstance(child, ast.Name) and child.id.lower() in {"session_id", "sessionid"}:
                        assigned_session_id = True
                    elif isinstance(child, ast.Attribute) and child.attr.lower() in {"session_id", "sid"}:
                        assigned_session_id = True
                    elif isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant) and str(child.slice.value).lower() in {"sid", "session_id"}:
                        assigned_session_id = True
            value = node.value
            if not assigned_session_id or not _user_controlled_expression(value):
                continue
            excerpt = ast.get_source_segment(source.content, node) or "request-controlled session identifier assignment"
            findings.append(Finding(
                technique_id=20, technique=TECHNIQUE_BY_ID[20].name,
                rule_id="ZY-SESSION-FIXATION-AST-001",
                title="Authentication handler assigns a request-controlled session identifier without visible rotation",
                severity="medium", confidence=.68,
                evidence=Evidence(file=source.path, line=node.lineno,
                                  excerpt=excerpt[:300], rule_id="ZY-SESSION-FIXATION-AST-001"),
                remediation="Never accept a client-selected session identifier as the authenticated session. Generate a fresh server-side identifier and rotate it after authentication and privilege changes.",
            ))
            break
    return findings



def _python_csrf_findings(source: SourceFile) -> list[Finding]:
    """Flag explicit Python CSRF opt-outs; this is configuration evidence, not exploit proof."""
    if not source.path.endswith(".py"):
        return []
    try:
        tree = ast.parse(source.content, filename=source.path)
    except (SyntaxError, ValueError):
        return []
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    def add(line: int, excerpt: str) -> None:
        key = (line, excerpt)
        if key in seen:
            return
        seen.add(key)
        rule_id = "ZY-CSRF-AST-001"
        findings.append(Finding(
            technique_id=3, technique=TECHNIQUE_BY_ID[3].name,
            rule_id=rule_id,
            title="Python endpoint or application explicitly opts out of CSRF protection",
            severity="medium", confidence=.72,
            evidence=Evidence(file=source.path, line=line,
                              excerpt=excerpt[:300], rule_id=rule_id),
            remediation="Keep CSRF protection enabled for cookie-authenticated state changes. If an endpoint must be exempt (for example, a signed webhook), isolate it and verify an independent signature and replay protection.",
        ))

    def disabled_config_entry(node: ast.expr) -> bool:
        return (
            isinstance(node, ast.Dict)
            and any(
                isinstance(key, ast.Constant) and key.value == "WTF_CSRF_ENABLED"
                and isinstance(value, ast.Constant) and value.value is False
                for key, value in zip(node.keys, node.values)
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                if _call_name(target).rsplit(".", 1)[-1].lower() == "csrf_exempt":
                    add(decorator.lineno, ast.get_source_segment(source.content, decorator) or "@csrf_exempt")
        elif isinstance(node, ast.Call):
            call_name = _call_name(node.func).lower()
            if call_name.endswith(".csrf.exempt") or call_name.endswith(".csrf_exempt"):
                add(node.lineno, ast.get_source_segment(source.content, node) or call_name)
            elif call_name.endswith(".update") and any(disabled_config_entry(arg) for arg in node.args):
                add(node.lineno, ast.get_source_segment(source.content, node) or "config.update({'WTF_CSRF_ENABLED': False})")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            disabled = isinstance(node.value, ast.Constant) and node.value.value is False
            if not disabled:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and target.id == "WTF_CSRF_ENABLED":
                    add(node.lineno, ast.get_source_segment(source.content, node) or "WTF_CSRF_ENABLED = False")
                elif (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "WTF_CSRF_ENABLED"
                ):
                    add(node.lineno, ast.get_source_segment(source.content, node) or "config['WTF_CSRF_ENABLED'] = False")
    return findings

def analyze_source_files(files: list[SourceFile]) -> list[Finding]:
    """Analyze source text only; never import, execute, compile, or contact project code."""
    findings: list[Finding] = []
    for source in files:
        lines = source.content.splitlines()
        for rule in RULES:
            technique = TECHNIQUE_BY_ID[rule.technique_id]
            for line_number, line in enumerate(lines, start=1):
                match = rule.pattern.search(line)
                if not match:
                    continue
                excerpt = line.strip()[:300]
                findings.append(Finding(technique_id=rule.technique_id, technique=technique.name,
                    rule_id=rule.rule_id, title=rule.title, severity=rule.severity,
                    confidence=rule.confidence, evidence=Evidence(file=source.path, line=line_number,
                    excerpt=excerpt, rule_id=rule.rule_id), remediation=rule.remediation))
        findings.extend(_python_ast_findings(source))
        findings.extend(_python_csrf_findings(source))
        findings.extend(_python_session_fixation_findings(source))
    # Stable de-duplication for repeated rules on the same line.
    unique: dict[tuple[str, str, int], Finding] = {}
    for item in findings:
        key = (item.rule_id, item.evidence.file, item.evidence.line)
        unique.setdefault(key, item)
    return sorted(unique.values(), key=lambda item: (item.evidence.file, item.evidence.line, item.rule_id))
