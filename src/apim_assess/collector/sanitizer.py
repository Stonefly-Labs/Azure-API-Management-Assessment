from __future__ import annotations

import hashlib
import re
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit
from xml.etree import ElementTree as ET

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import DefusedXMLParser

from apim_assess.models.policy import PolicyDocument

REDACTED = "<REDACTED_SECRET>"
DYNAMIC = "__EXPRESSION__"
REFERENCE = "__NAMED_VALUE__"
LITERAL_URL = "__LITERAL_URL__"
LITERAL_ORIGIN = "__LITERAL_ORIGIN__"
COGNITIVE_AUDIENCE = "__COGNITIVE_AUDIENCE__"
MAX_XML_BYTES = 512 * 1024
SECTIONS = ("inbound", "backend", "outbound", "on-error")
TAGS = {
    "policies",
    "fragment",
    *SECTIONS,
    "base",
    "include-fragment",
    "choose",
    "when",
    "otherwise",
    "validate-jwt",
    "validate-azure-ad-token",
    "validate-client-certificate",
    "openid-config",
    "issuer-signing-keys",
    "decryption-keys",
    "key",
    "audiences",
    "audience",
    "issuers",
    "issuer",
    "required-claims",
    "claim",
    "value",
    "identities",
    "identity",
    "client-application-ids",
    "application-id",
    "backend-application-ids",
    "rate-limit",
    "rate-limit-by-key",
    "limit-concurrency",
    "cors",
    "allowed-origins",
    "origin",
    "allowed-methods",
    "method",
    "allowed-headers",
    "header",
    "expose-headers",
    "set-backend-service",
    "forward-request",
    "return-response",
    "set-header",
    "set-body",
    "set-variable",
    "set-status",
    "set-url",
    "send-request",
    "send-one-way-request",
    "retry",
    "authentication-managed-identity",
    "authentication-basic",
    "authentication-certificate",
    "set-query-parameter",
    "rewrite-uri",
    "cache-lookup",
    "cache-store",
    "ip-filter",
    "address",
    "address-range",
    "check-header",
    "quota",
    "quota-by-key",
    "log-to-eventhub",
    "trace",
    "message",
    "metadata",
    "set-method",
    "find-and-replace",
    "validate-content",
    "validate-parameters",
    "validate-headers",
    "json-to-xml",
    "xml-to-json",
    "llm-token-limit",
    "azure-openai-token-limit",
    "llm-emit-token-metric",
    "azure-openai-emit-token-metric",
    "dimension",
    "validate-graphql-request",
    "authorize",
    "rule",
}
BOOL_ATTRIBUTES = {
    "allow-credentials",
    "terminate-unmatched-request",
    "ignore-error",
    "validate-trust",
    "validate-revocation",
    "validate-not-before",
    "validate-not-after",
    "require-signed-tokens",
    "require-expiration-time",
    "validate-connectivity",
    "estimate-prompt-tokens",
    "ignore-case",
}
NUMBER_ATTRIBUTES = {
    "calls",
    "renewal-period",
    "max-count",
    "increment-count",
    "code",
    "count",
    "interval",
    "timeout",
    "timeout-ms",
    "max-size",
    "duration",
    "tokens-per-minute",
    "token-quota",
    "max-depth",
    "failed-check-httpcode",
}
ENUM_ATTRIBUTES = {
    "exists-action": {"delete", "override", "append", "skip"},
    "size-exceeded-action": {"prevent", "detect", "ignore"},
    "caching-type": {"internal", "external", "prefer-external"},
    "token-quota-period": {"Hourly", "Daily", "Weekly", "Monthly", "Yearly"},
}
IMPLEMENTATION_HEADERS = {"x-powered-by", "x-aspnet-version", "server"}
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "ocp-apim-subscription-key",
    "x-api-key",
    "api-key",
    "x-functions-key",
    "x-goog-api-key",
    "anthropic-api-key",
}
SENSITIVE_QUERY_PARAMS = {
    "key",
    "api-key",
    "api_key",
    "x-api-key",
    "code",
    "sig",
    "token",
    "access_token",
    "client_secret",
    "password",
    "secret",
}
SENSITIVE_VARIABLE_NAME = re.compile(
    r"(?:secret|password|passwd|pwd|api[-_]?key|access[-_]?key|connection[-_]?string)",
    re.IGNORECASE,
)
NAMED_VALUE_TOKEN = re.compile(r"\{\{\s*([^{}\s]+?)\s*\}\}")
LITERAL_URL_PATTERN = re.compile(r"(?i)https?://(?![\s\"')}]*\{\{)[a-z0-9.-]+")
EXPRESSION_TOKEN = re.compile(
    r'(?P<string>@"(?:[^"]|"")*"|"(?:[^"\\]|\\.)*")'
    r"|(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<char>'(?:[^'\\]|\\.)')"
)
LITERAL_TOKEN = r"\x00[0-9]+\x00"
CONTEXT_LOOKUP_PATTERN = re.compile(
    r"context\.(?:Variables|Request\.Headers|Response\.Headers|Request\.Url\.Query|"
    r"Request\.OriginalUrl\.Query|Request\.MatchedParameters)\s*"
    rf"(?:\[\s*{LITERAL_TOKEN}\s*\]|\.GetValueOrDefault(?:<string>)?\(\s*"
    rf"{LITERAL_TOKEN}\s*(?:,\s*(?P<default>{LITERAL_TOKEN})\s*)?\))"
)
SENSITIVE_ASSIGNMENT = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*([^;{}]+)")
SecretReason = Literal[
    "literal credential value", "credential pattern", "unresolved credential expression"
]
REVIEW_EXPRESSION: SecretReason = "unresolved credential expression"
SECRET_PATTERN = re.compile(
    r"(?i)((?<![A-Za-z0-9_-])bearer\s+(?!\{\{)[^\s\"'<>]+|"
    r"(?<![A-Za-z0-9_-])basic\s+(?!\{\{)(?![A-Za-z0-9_-]+=[\"\'])[A-Za-z0-9+/=]{8,}|"
    r"(?:password|pwd|api[-_]?key|accountkey|sharedaccesskey|sharedaccesssignature|"
    r"instrumentationkey|client[-_]?secret|access[-_]?token)\s*[=:]\s*(?!\{\{)[^\s\"'<>]+|"
    r"[?&](?:sig|api[-_]?key|x-api-key|code|client_secret|access_token)=(?!\{\{)[^&\s\"'<>]+|"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b)"
)


def has_literal_url(value: str) -> bool:
    return bool(LITERAL_URL_PATTERN.search(value))


def _credential_pattern(value: str) -> bool:
    # Joining spans across a named value can misread the next form parameter as its value.
    if any(SECRET_PATTERN.search(span) for span in NAMED_VALUE_TOKEN.split(value)[::2]):
        return True
    if value.startswith(("https://", "http://")):
        try:
            parsed = urlsplit(value)
            return bool(
                parsed.username
                or parsed.password
                or any(
                    key.casefold() in SENSITIVE_QUERY_PARAMS
                    and NAMED_VALUE_TOKEN.sub("", val).strip()
                    for key, val in parse_qsl(
                        parsed.query, keep_blank_values=True, max_num_fields=1000
                    )
                )
            )
        except ValueError:
            return False
    return False


def _is_hardcoded_secret_value(raw: str) -> bool:
    stripped = raw.strip()
    if not stripped or stripped in {
        REDACTED,
        DYNAMIC,
        REFERENCE,
        LITERAL_URL,
        LITERAL_ORIGIN,
        COGNITIVE_AUDIENCE,
    }:
        return False
    without_nv = NAMED_VALUE_TOKEN.sub("", stripped).strip()
    if not without_nv or without_nv.casefold() in {
        "bearer",
        "basic",
        "digest",
        "token",
        "apikey",
        "api-key",
    }:
        return False
    if without_nv == ":":
        return False
    return True


def _decode_expression_string(token: str) -> str | None:
    if token.startswith('@"'):
        return token[2:-1].replace('""', '"')
    escapes = {
        "'": "'",
        '"': '"',
        "\\": "\\",
        "0": "\0",
        "a": "\a",
        "b": "\b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
    }
    valid = True

    def decode(match: re.Match[str]) -> str:
        nonlocal valid
        value = match.group(1)
        if value in escapes:
            return escapes[value]
        if value[0] in {"u", "U", "x"} and int(value[1:], 16) <= 0x10FFFF:
            return chr(int(value[1:], 16))
        valid = False
        return ""

    value = re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{1,4}|.)", decode, token[1:-1])
    return value if valid else None


def _expression_value_reason(code: str, literals: list[str]) -> SecretReason | None:
    # Only recognize simple value construction; arbitrary C# calls need review, not execution.
    code = re.sub(r"\(\s*(?:string|System\.String|object)\s*\)", "", code)
    code = CONTEXT_LOOKUP_PATTERN.sub(
        lambda match: "\x01" + (" + " + match["default"] if match["default"] else ""),
        code,
    )
    code = re.sub(r"\bcontext(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b", "\x01", code)
    code = re.sub(r"\b(?:string|String|System\.String)\.Concat\s*\(", "(", code)
    if not re.fullmatch(rf"(?:\s|\x01|{LITERAL_TOKEN}|[()+?,])*", code):
        return REVIEW_EXPRESSION
    values = [literals[int(match.group()[1:-1])] for match in re.finditer(LITERAL_TOKEN, code)]
    return (
        "literal credential value"
        if any(_is_hardcoded_secret_value(value) for value in values)
        else None
    )


def _secret_reason(raw: str, *, sensitive: bool = False) -> SecretReason | None:
    stripped = raw.strip()
    if not stripped.startswith(("@(", "@{")):
        if sensitive and _is_hardcoded_secret_value(raw):
            return "literal credential value"
        return "credential pattern" if _credential_pattern(stripped) else None

    literals: list[str] = []
    review = False
    pattern = False
    expression = stripped[2:-1]

    def tokenize(match: re.Match[str]) -> str:
        nonlocal review, pattern
        if match["comment"] is not None:
            pattern |= _credential_pattern(match.group())
            # XML attribute normalization can erase newlines terminating C# line comments.
            review |= match.group().startswith("//")
            return " "
        if match["char"] is not None:
            return match.group()
        interpolated = match.start() > 0 and expression[match.start() - 1] == "$"
        value = None if interpolated else _decode_expression_string(match.group())
        if value is None:
            review = True
            value = ""
        pattern |= _credential_pattern(value)
        literals.append(value)
        return f"\0{len(literals) - 1}\0"

    code = EXPRESSION_TOKEN.sub(tokenize, expression)
    if pattern:
        return "credential pattern"
    # Interpolation and unrecognized quoting cannot be safely interpreted by this bounded scanner.
    review |= any(char in code for char in ('"', "$", "\\"))
    candidates = [
        match[2]
        for match in SENSITIVE_ASSIGNMENT.finditer(code)
        if SENSITIVE_VARIABLE_NAME.search(match[1])
    ]
    if sensitive:
        candidates.extend(
            [code] if stripped.startswith("@(") else re.findall(r"\breturn\s+([^;]+);", code)
        )
        if not candidates:
            review = True
    for candidate in candidates:
        reason = _expression_value_reason(candidate, literals)
        if reason and reason != REVIEW_EXPRESSION:
            return reason
        review |= reason == REVIEW_EXPRESSION
    return REVIEW_EXPRESSION if review else None


class _LineTrackingBuilder(ET.TreeBuilder):
    def __init__(self) -> None:
        super().__init__()
        self.expat: Any = None
        self.lines: dict[int, int] = {}
        self.comments: list[tuple[str, int]] = []

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        elem = super().start(tag, attrs)
        if self.expat is not None:
            self.lines[id(elem)] = int(self.expat.CurrentLineNumber)
        return elem

    def comment(self, text: str | None) -> ET.Element:
        self.comments.append((text or "", int(self.expat.CurrentLineNumber)))
        return super().comment(text)


def _parse_xml_with_lines(
    xml: str,
) -> tuple[ET.Element, dict[int, int], list[tuple[str, int]]]:
    builder = _LineTrackingBuilder()
    parser: Any = DefusedXMLParser(
        target=builder,
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    )
    builder.expat = getattr(parser, "parser", getattr(parser, "_parser", None))
    parser.feed(xml)
    root = parser.close()
    if not isinstance(root, ET.Element):
        raise ValueError("Invalid XML root")
    return root, builder.lines, builder.comments


def _scan_policy(
    root: ET.Element,
    lines: dict[int, int],
    comments: list[tuple[str, int]],
    *,
    fragment: bool,
) -> tuple[list[str], list[str], list[str], list[str]]:
    secret_locations: list[str] = []
    review_locations: list[str] = []
    hardcoded_urls: list[str] = []
    named_values: set[str] = set()

    def _with_line(loc: str, node: ET.Element) -> str:
        lineno = lines.get(id(node))
        return f"{loc}:L{lineno}" if lineno is not None else loc

    def record(raw: str, loc: str, node: ET.Element, *, sensitive: bool = False) -> None:
        reason = _secret_reason(raw, sensitive=sensitive)
        if reason:
            locations = review_locations if reason == REVIEW_EXPRESSION else secret_locations
            lineno = lines.get(id(node))
            position = f"; policy document line {lineno}, opening tag" if lineno is not None else ""
            locations.append(f"{_with_line(loc, node)} ({reason}{position})")

    def visit(node: ET.Element, section: str, parent_tag: str | None) -> None:
        current_section = (
            "fragment" if fragment else node.tag if node.tag in SECTIONS else section or "policies"
        )
        for raw_attr in node.attrib.values():
            for match in NAMED_VALUE_TOKEN.finditer(raw_attr):
                named_values.add(reference_id(match.group(1).casefold()))
        if node.text:
            for match in NAMED_VALUE_TOKEN.finditer(node.text):
                named_values.add(reference_id(match.group(1).casefold()))

        if node.tag == "set-backend-service" and has_literal_url(node.attrib.get("base-url", "")):
            hardcoded_urls.append(
                _with_line(f"{current_section}/set-backend-service@base-url", node)
            )
        elif node.tag == "set-url" and has_literal_url((node.text or "").strip()):
            prefix = (
                f"{current_section}/{parent_tag}"
                if parent_tag in {"send-request", "send-one-way-request"}
                else current_section
            )
            hardcoded_urls.append(_with_line(f"{prefix}/set-url", node))
        elif node.tag == "rewrite-uri" and has_literal_url(node.attrib.get("template", "")):
            hardcoded_urls.append(_with_line(f"{current_section}/rewrite-uri@template", node))

        if node.tag == "authentication-basic":
            record(
                node.attrib.get("password", ""),
                f"{current_section}/authentication-basic@password",
                node,
                sensitive=True,
            )
        sensitive_variable = node.tag == "set-variable" and bool(
            SENSITIVE_VARIABLE_NAME.search(node.attrib.get("name", ""))
        )
        if sensitive_variable:
            record(
                node.attrib.get("value", ""),
                f"{current_section}/set-variable",
                node,
                sensitive=True,
            )
        signing_key = (
            node.tag == "key"
            and parent_tag in {"issuer-signing-keys", "decryption-keys"}
            and not node.attrib.get("certificate-id")
        )
        if signing_key:
            record(
                node.text or "",
                f"{current_section}/validate-jwt/{parent_tag}/key",
                node,
                sensitive=True,
            )

        for key, raw_attr in node.attrib.items():
            if (node.tag == "authentication-basic" and key == "password") or (
                sensitive_variable and key == "value"
            ):
                continue
            record(raw_attr, f"{current_section}/{node.tag}@{key}", node)

        raw_text = (node.text or "").strip()
        if raw_text and not signing_key:
            loc = (
                f"{current_section}/{parent_tag}/value"
                if node.tag == "value" and parent_tag in {"set-header", "set-query-parameter"}
                else f"{current_section}/{node.tag}"
            )
            record(raw_text, loc, node)
        if node.tail:
            record(node.tail, f"{current_section}/text", node)

        for child in node:
            name = node.attrib.get("name", "").strip().lower()
            sensitive_value = (
                child.tag == "value"
                and node.attrib.get("exists-action", "").lower() != "delete"
                and (
                    node.tag == "set-header"
                    and name in SENSITIVE_HEADERS
                    or node.tag == "set-query-parameter"
                    and name in SENSITIVE_QUERY_PARAMS
                )
            )
            if sensitive_value:
                record(
                    child.text or "",
                    f"{current_section}/{node.tag}[name={name}]",
                    child,
                    sensitive=True,
                )
            visit(child, current_section, node.tag)

    visit(root, "fragment" if fragment else "", None)
    for text, lineno in comments:
        if _credential_pattern(text):
            secret_locations.append(
                f"xml/comment:L{lineno} "
                f"(credential pattern; policy document line {lineno}, comment start)"
            )
    return (
        list(dict.fromkeys(secret_locations)),
        list(dict.fromkeys(review_locations)),
        list(dict.fromkeys(hardcoded_urls)),
        sorted(named_values),
    )


def reference_id(value: str) -> str:
    return "ref_" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def value_kind(value: object) -> str:
    if value is None:
        return "unknown"
    if not isinstance(value, str):
        raise ValueError("Invalid URL metadata")
    if not value:
        return "none"
    if "@(" in value or "@{" in value or "{{" in value:
        return "dynamic"
    return "literal"


def ai_backend_kind(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "unknown"
    if value_kind(value) != "literal":
        return "unknown"
    try:
        parsed = urlsplit(value)
        hostname = (parsed.hostname or "").casefold()
    except ValueError:
        return "unknown"
    if parsed.scheme not in {"https", "http"} or not hostname:
        return "unknown"
    if hostname.endswith(".openai.azure.com") or (
        hostname.endswith((".cognitiveservices.azure.com", ".services.ai.azure.com"))
        and "/openai" in parsed.path.casefold()
    ):
        return "azure_openai"
    if hostname in {"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"} or (
        hostname.endswith(".services.ai.azure.com")
        or hostname == "aiplatform.googleapis.com"
        or hostname.endswith(".aiplatform.googleapis.com")
    ):
        return "llm"
    return "other"


def url_api_key(value: object) -> bool | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit(value)
        keys = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=1000)
    except ValueError:
        return None
    if (
        parsed.username
        or parsed.password
        or any(key.casefold() in {"api-key", "x-api-key", "api_key", "key"} for key, _ in keys)
    ):
        return True
    return False if value_kind(value) == "literal" and parsed.hostname else None


def _oauth_configured(node: ET.Element) -> bool:
    def literal(value: str | None) -> bool:
        value = (value or "").strip()
        return bool(
            value
            and value not in {"*", REDACTED, DYNAMIC, REFERENCE}
            and "{{" not in value
            and not value.startswith(("@(", "@{"))
        )

    def restricted(container: str, child: str) -> bool:
        items = node.findall(f"{container}/{child}")
        return bool(items) and all(literal(item.text) for item in items)

    source = node.get(
        "header-name", "Authorization" if node.tag == "validate-azure-ad-token" else ""
    )
    source = node.get("query-parameter-name", source)
    if not literal(source) or node.get("token-value") is not None:
        return False
    status = node.get("failed-validation-httpcode", "401")
    if not status.isdigit() or not 400 <= int(status) <= 599:
        return False
    if node.tag == "validate-azure-ad-token":
        endpoint = node.get("authentication-endpoint")
        if endpoint is not None and endpoint.strip().casefold().removeprefix("https://").rstrip(
            "/"
        ) not in {"login.microsoftonline.com", "login.microsoftonline.us"}:
            return False
        return literal(node.get("tenant-id")) and any(
            restricted(container, child)
            for container, child in (
                ("audiences", "audience"),
                ("client-application-ids", "application-id"),
                ("backend-application-ids", "application-id"),
            )
        )
    if any(
        node.get(attribute, "true").casefold() != "true"
        for attribute in ("require-signed-tokens", "require-expiration-time")
    ):
        return False
    discovery = False
    for config in node.findall("openid-config"):
        url = config.get("url", "")
        try:
            parsed = urlsplit(url)
            discovery = discovery or bool(
                literal(url)
                and parsed.scheme == "https"
                and parsed.hostname
                and not parsed.username
                and not parsed.password
            )
        except ValueError:
            continue
    keys = any(
        literal(key.text)
        or literal(key.get("certificate-id"))
        or literal(key.get("n"))
        and literal(key.get("e"))
        for key in node.findall("issuer-signing-keys/key")
    )
    return restricted("audiences", "audience") and (
        discovery or keys and restricted("issuers", "issuer")
    )


def sanitize_policy(
    source: str, xml: str, *, fragment: bool = False, already_sanitized: bool = False
) -> PolicyDocument:
    def unavailable(code: str) -> PolicyDocument:
        return PolicyDocument(source=source, status="unavailable", error_code=code)

    if len(xml.encode("utf-8")) > MAX_XML_BYTES:
        return unavailable("XML_TOO_LARGE")
    try:
        root, lines, comments = _parse_xml_with_lines(xml)
    except (ET.ParseError, DefusedXmlException, ValueError):
        return unavailable("INVALID_XML")
    if root.tag != ("fragment" if fragment else "policies"):
        return unavailable("INVALID_XML_ROOT")
    nodes = list(root.iter())
    if len(nodes) > 10000:
        return unavailable("XML_TOO_COMPLEX")
    if fragment and any(node.tag in {*SECTIONS, "base", "include-fragment"} for node in nodes):
        return unavailable("INVALID_FRAGMENT_STRUCTURE")
    secret_locations, review_locations, hardcoded_urls, named_value_refs = (
        ([], [], [], [])
        if already_sanitized
        else _scan_policy(root, lines, comments, fragment=fragment)
    )
    secret_pattern = bool(secret_locations)
    header_values: dict[int, str] = {}
    for header in root.iter("check-header"):
        if header.attrib.get("name", "").casefold() == "x-azure-fdid":
            for child in header:
                raw = (child.text or "").strip()
                if child.tag != "value":
                    continue
                if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", raw):
                    header_values[id(child)] = reference_id(raw.casefold())
                elif already_sanitized and re.fullmatch(r"ref_[a-f0-9]{64}", raw):
                    header_values[id(child)] = raw

    def scrub(node: ET.Element, depth: int) -> bool:
        if depth > 64:
            return False
        if node.tag not in TAGS:
            node.tag = "unrecognized-policy"
        attributes: dict[str, str] = {}
        oauth = node.tag in {"validate-jwt", "validate-azure-ad-token"}
        configured = (
            (
                node.get("oauth-validator-configured")
                if already_sanitized
                else str(_oauth_configured(node)).lower()
            )
            if oauth
            else None
        )
        for key, raw in node.attrib.items():
            if key not in {
                *BOOL_ATTRIBUTES,
                *NUMBER_ATTRIBUTES,
                *ENUM_ATTRIBUTES,
                "name",
                "fragment-id",
                "backend-id",
                "base-url",
                "url",
                "template",
                "header-name",
                "query-parameter-name",
                "token-value",
                "tenant-id",
                "counter-key",
                "key",
                "increment-condition",
                "condition",
                "certificate-id",
                "resource",
                "client-id",
                "output-token-variable-name",
                "namespace",
                "ai-backend-kind",
                "ai-api-key",
            }:
                continue
            if key == "ai-backend-kind":
                if already_sanitized and raw in {"azure_openai", "llm", "other", "unknown"}:
                    attributes[key] = raw
                continue
            if key == "ai-api-key":
                if already_sanitized and raw in {"true", "false", "unknown"}:
                    attributes[key] = raw
                continue
            if already_sanitized and (
                raw in {DYNAMIC, REFERENCE, LITERAL_URL, REDACTED, COGNITIVE_AUDIENCE}
                or re.fullmatch(r"ref_[a-f0-9]{64}", raw)
            ):
                safe = raw
            elif key in BOOL_ATTRIBUTES and raw.lower() in {"true", "false"}:
                safe = raw.lower()
            elif key in NUMBER_ATTRIBUTES and re.fullmatch(r"[0-9]{1,12}", raw):
                safe = raw
            elif key in ENUM_ATTRIBUTES and raw in ENUM_ATTRIBUTES[key]:
                safe = raw
            elif (
                key == "name"
                and node.tag in {"set-header", "check-header"}
                and raw.lower()
                in IMPLEMENTATION_HEADERS
                | {"authorization", "api-key", "x-api-key", "x-azure-fdid"}
            ):
                safe = raw.lower()
            elif key == "resource" and raw.rstrip("/") == "https://cognitiveservices.azure.com":
                safe = COGNITIVE_AUDIENCE
            elif key in {"base-url", "url", "template"} and has_literal_url(raw):
                safe = LITERAL_URL
            elif raw.startswith(("@(", "@{")):
                safe = DYNAMIC
            elif "{{" in raw:
                safe = REFERENCE
            elif key in {"fragment-id", "backend-id", "namespace"}:
                safe = reference_id(raw)
            else:
                safe = REDACTED
            attributes[key] = safe
            if key == "base-url" and not already_sanitized:
                attributes["ai-backend-kind"] = ai_backend_kind(raw)
                key_presence = url_api_key(raw)
                attributes["ai-api-key"] = (
                    "unknown" if key_presence is None else str(key_presence).lower()
                )
        node.attrib.clear()
        if configured in {"true", "false"}:
            attributes["oauth-validator-configured"] = configured
        node.attrib.update(attributes)
        if node.text and node.text.strip():
            raw_text = node.text.strip()
            if id(node) in header_values:
                node.text = header_values[id(node)]
            elif node.tag == "set-url":
                if already_sanitized and raw_text in {DYNAMIC, REFERENCE, LITERAL_URL, REDACTED}:
                    node.text = raw_text
                elif has_literal_url(raw_text):
                    node.text = LITERAL_URL
                elif raw_text.startswith(("@(", "@{")):
                    node.text = DYNAMIC
                elif "{{" in raw_text:
                    node.text = REFERENCE
                else:
                    node.text = REDACTED
            elif node.tag == "origin":
                if raw_text == "*":
                    node.text = "*"
                elif raw_text.startswith(("@(", "@{")):
                    node.text = DYNAMIC
                elif "{{" in raw_text:
                    node.text = REFERENCE
                elif already_sanitized and raw_text in {DYNAMIC, REFERENCE, LITERAL_ORIGIN}:
                    node.text = raw_text
                else:
                    parsed = urlsplit(raw_text)
                    node.text = (
                        LITERAL_ORIGIN
                        if parsed.scheme in {"http", "https"}
                        and parsed.netloc
                        and not parsed.username
                        and not parsed.password
                        and not parsed.query
                        and not parsed.fragment
                        and parsed.path in {"", "/"}
                        else REDACTED
                    )
            else:
                node.text = REDACTED
        else:
            node.text = None
        node.tail = None
        return all(scrub(child, depth + 1) for child in node)

    try:
        if not scrub(root, 0):
            return unavailable("XML_TOO_COMPLEX")
    except ValueError:
        return unavailable("INVALID_POLICY_VALUE")
    safe_xml = ET.tostring(root, encoding="unicode")
    if len(safe_xml.encode("utf-8")) > MAX_XML_BYTES:
        return unavailable("XML_TOO_LARGE")
    return PolicyDocument(
        source=source,
        status="available",
        xml=safe_xml,
        has_inline_secret_pattern=secret_pattern,
        inline_secret_locations=secret_locations,
        inline_secret_review_locations=review_locations,
        hardcoded_urls=hardcoded_urls,
        named_value_refs=named_value_refs,
    )
