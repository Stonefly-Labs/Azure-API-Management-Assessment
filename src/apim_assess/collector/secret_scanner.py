from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

import tree_sitter_c_sharp
from detect_secrets.plugins.azure_storage_key import AzureStorageKeyDetector
from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.github_token import GitHubTokenDetector
from detect_secrets.plugins.gitlab_token import GitLabTokenDetector
from detect_secrets.plugins.high_entropy_strings import (
    Base64HighEntropyString,
    HexHighEntropyString,
)
from detect_secrets.plugins.jwt import JwtTokenDetector
from detect_secrets.plugins.keyword import CONFIG_DENYLIST_REGEX_TO_GROUP, KeywordDetector
from detect_secrets.plugins.openai import OpenAIDetector
from detect_secrets.plugins.private_key import PrivateKeyDetector
from detect_secrets.plugins.slack import SlackDetector
from detect_secrets.plugins.stripe import StripeDetector
from graphql import GraphQLSyntaxError
from graphql.language import (
    ArgumentNode,
    Lexer,
    NullValueNode,
    ObjectFieldNode,
    Source,
    TokenKind,
    VariableDefinitionNode,
    VariableNode,
    parse,
)
from graphql.language import Node as GraphQLNode
from tree_sitter import Language, Node, Parser

NAMED_VALUE_TOKEN = re.compile(r"\{\{\s*([^{}\s]+?)\s*\}\}")
SENSITIVE_VARIABLE_NAME = re.compile(
    r"(?:secret|password|passwd|pwd|api[-_]?key|access[-_]?key|connection[-_]?string|"
    r"(?:access|refresh|auth)[-_]?token)",
    re.IGNORECASE,
)
_LANGUAGE = Language(tree_sitter_c_sharp.language())
_DETECTORS: tuple[BasePlugin, ...] = (
    AzureStorageKeyDetector(),
    GitHubTokenDetector(),
    GitLabTokenDetector(),
    JwtTokenDetector(),
    OpenAIDetector(),
    PrivateKeyDetector(),
    SlackDetector(),
    StripeDetector(),
)
_KEYWORDS = KeywordDetector()
_ENTROPY = (Base64HighEntropyString(), HexHighEntropyString())
_CREDENTIAL_PARAMETERS = {
    "key",
    "apikey",
    "xapikey",
    "code",
    "sig",
    "token",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "password",
    "pwd",
    "secret",
    "accountkey",
    "sharedaccesskey",
    "sharedaccesssignature",
}


@dataclass(frozen=True)
class SecretSignal:
    reason: str
    review: bool = False


def _literal_value(value: str) -> bool:
    value = NAMED_VALUE_TOKEN.sub("", value).strip()
    return bool(value) and value.casefold() not in {
        "bearer",
        "basic",
        "digest",
        "token",
        "apikey",
        "api-key",
        ":",
        "<redacted_secret>",
        "__expression__",
        "__named_value__",
        "__literal_url__",
        "__literal_origin__",
        "__cognitive_audience__",
    }


def _credential_parameters(value: str) -> bool:
    parsed = urlsplit(value) if value.startswith(("https://", "http://")) else None
    if parsed and any(_literal_value(part or "") for part in (parsed.username, parsed.password)):
        return True
    query = parsed.query if parsed else value
    return any(
        key.casefold().replace("-", "").replace("_", "") in _CREDENTIAL_PARAMETERS
        and _literal_value(val)
        for key, val in parse_qsl(query, keep_blank_values=True, max_num_fields=1000)
    )


def _graphql_keyword_text(value: str) -> str:
    # Suppress keyword evidence only after proving GraphQL reference/type syntax.
    try:
        lexer = Lexer(Source(value))
        depth = 0
        for _ in range(20001):
            token = lexer.advance()
            if token.kind == TokenKind.EOF:
                break
            if token.kind in {TokenKind.BRACE_L, TokenKind.BRACKET_L, TokenKind.PAREN_L}:
                depth += 1
                if depth > 32:
                    return value
            elif token.kind in {TokenKind.BRACE_R, TokenKind.BRACKET_R, TokenKind.PAREN_R}:
                depth -= 1
        else:
            return value
        document = parse(value, max_tokens=20000)
    except GraphQLSyntaxError:
        # Invalid/over-budget input retains the original keyword review, not a clean result.
        return value

    replacements: list[tuple[int, int, str]] = []
    stack: list[GraphQLNode] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, VariableDefinitionNode) and node.loc and node.type.loc:
            end = node.type.loc.end
            replacement = ""
            if node.default_value is not None and node.default_value.loc:
                end = node.default_value.loc.end
                if not isinstance(node.default_value, NullValueNode):
                    literal = value[node.default_value.loc.start : end]
                    replacement = f"{node.variable.name.value}: {literal}"
            replacements.append((node.loc.start, end, replacement))
            continue
        elif (
            isinstance(node, (ArgumentNode, ObjectFieldNode))
            and isinstance(node.value, (VariableNode, NullValueNode))
            and node.loc
        ):
            replacements.append((node.loc.start, node.loc.end, ""))
        for key in node.keys:
            child: object = getattr(node, key)
            if isinstance(child, GraphQLNode):
                stack.append(child)
            elif isinstance(child, tuple):
                stack.extend(item for item in child if isinstance(item, GraphQLNode))

    parts: list[str] = []
    end = 0
    for start, stop, replacement in sorted(replacements):
        parts.extend((value[end:start], replacement))
        end = stop
    parts.append(value[end:])
    return "".join(parts)


def _literal_signal(
    value: str, *, sensitive: bool = False, comment: bool = False
) -> SecretSignal | None:
    review = None
    keyword_match = False
    for span in NAMED_VALUE_TOKEN.split(value)[::2]:
        for detector in _DETECTORS:
            # analyze_line/scan_line can verify credentials and log their values. Never call them.
            if next(detector.analyze_string(span), None) is not None:
                return SecretSignal(f"detect-secrets {type(detector).__name__}")
        if next(_KEYWORDS.analyze_string(span, CONFIG_DENYLIST_REGEX_TO_GROUP), None) is not None:
            keyword_match = True
        if len(span) >= 24:
            for detector in _ENTROPY:
                if any(
                    len(candidate) >= 24
                    and detector.calculate_shannon_entropy(candidate) > detector.entropy_limit
                    for candidate in detector.analyze_string(json.dumps(span))
                ):
                    review = SecretSignal(
                        f"suspicious literal (detect-secrets {type(detector).__name__})", True
                    )
    if keyword_match and any(
        next(_KEYWORDS.analyze_string(span, CONFIG_DENYLIST_REGEX_TO_GROUP), None) is not None
        for span in NAMED_VALUE_TOKEN.split(_graphql_keyword_text(value))[::2]
    ):
        review = SecretSignal("suspicious literal (detect-secrets KeywordDetector)", True)
    if not comment:
        if sensitive and _literal_value(value):
            return SecretSignal("literal credential value")
        try:
            if _credential_parameters(value):
                return SecretSignal("literal credential parameter")
        except ValueError:
            review = SecretSignal("literal URL or parameter inspection needs review", True)
    parts = value.split()
    if (
        len(parts) == 2
        and parts[0].casefold() in {"bearer", "basic"}
        and len(parts[1]) >= 16
        and _literal_value(parts[1])
    ):
        review = SecretSignal("suspicious literal authorization value", True)
    return review


def _decode(value: str, *, verbatim: bool = False) -> str | None:
    if verbatim:
        return value.replace('""', '"')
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
        escape = match[1]
        if escape in escapes:
            return escapes[escape]
        if escape[0] in {"u", "U", "x"} and int(escape[1:], 16) <= 0x10FFFF:
            return chr(int(escape[1:], 16))
        valid = False
        return ""

    decoded = re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{1,4}|.)", decode, value)
    return decoded if valid else None


class _Expression:
    def __init__(self, value: str) -> None:
        body = "{ return " + value[2:-1] + "; }" if value.startswith("@(") else value[1:]
        self.source = ("class Policy { object Evaluate() " + body + " }").encode("utf-8")
        self.root = Parser(_LANGUAGE).parse(self.source).root_node
        self.nodes: list[Node] = []
        self.bindings: dict[tuple[int, str], list[Node]] = {}
        self.incomplete = self.root.has_error
        stack = [self.root]
        while stack:
            node = stack.pop()
            self.nodes.append(node)
            if len(self.nodes) > 20000:
                self.incomplete = True
                break
            stack.extend(reversed(node.named_children))
            if node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                scope = node.parent
                while scope and scope.type != "block":
                    scope = scope.parent
                if name and scope:
                    definitions = self.bindings.setdefault((scope.id, self.text(name)), [])
                    if len(node.named_children) > 1:
                        definitions.append(node.named_children[-1])
        for node in self.nodes:
            if node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left and right and left.type == "identifier":
                    scope = node.parent
                    while scope:
                        key = (scope.id, self.text(left))
                        if key in self.bindings:
                            self.bindings[key].append(right)
                            break
                        scope = scope.parent

    def text(self, node: Node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8")

    def literal(self, node: Node) -> str | None:
        if node.type in {"string_literal", "verbatim_string_literal"}:
            text = self.text(node)
            value = (
                _decode(text[1:-1])
                if node.type == "string_literal"
                else _decode(text[2:-1], verbatim=True)
            )
            if value is None:
                self.incomplete = True
            return value
        return None

    def chunks(self, node: Node) -> Iterator[str]:
        verbatim = self.text(node).startswith(('$@"', '@$"'))
        chunks = [""]
        for child in node.named_children:
            if child.type in {"string_content", "escape_sequence"}:
                chunks[-1] += self.text(child)
            elif child.type == "interpolation":
                chunks.append("")
        for chunk in chunks:
            # APIM expands named values before C# interprets escaped interpolation braces.
            value = _decode(chunk, verbatim=verbatim)
            if value is None:
                self.incomplete = True
            else:
                yield value

    def constant(self, node: Node, depth: int = 0) -> str | None:
        if depth > 32:
            self.incomplete = True
            return None
        literal = self.literal(node)
        if literal is not None:
            return literal
        if (
            node.type in {"parenthesized_expression", "cast_expression", "argument"}
            and node.named_children
        ):
            return self.constant(node.named_children[-1], depth + 1)
        if node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if operator and self.text(operator) == "+" and left and right:
                first, second = self.constant(left, depth + 1), self.constant(right, depth + 1)
                if first is not None and second is not None:
                    return first + second
        return None

    def values(self, node: Node, seen: frozenset[int] = frozenset()) -> Iterator[tuple[str, bool]]:
        if node.id in seen:
            return
        if len(seen) > 32:
            self.incomplete = True
            return
        seen = seen | {node.id}
        literal = self.literal(node)
        if literal is not None:
            yield literal, True
        elif node.type == "identifier":
            scope = node.parent
            while scope:
                definitions = self.bindings.get((scope.id, self.text(node)))
                if definitions is not None:
                    for definition in definitions:
                        for value, definite in self.values(definition, seen):
                            yield value, definite and len(definitions) == 1
                    break
                scope = scope.parent
        elif node.type == "interpolated_string_expression":
            yield from ((chunk, True) for chunk in self.chunks(node))
            for child in node.named_children:
                if child.type == "interpolation":
                    for expression in child.named_children:
                        if expression.type not in {
                            "interpolation_brace",
                            "interpolation_alignment_clause",
                            "interpolation_format_clause",
                        }:
                            yield from self.values(expression, seen)
        elif node.type in {"cast_expression", "parenthesized_expression", "argument"}:
            if node.named_children:
                yield from self.values(node.named_children[-1], seen)
        elif node.type in {"binary_expression", "conditional_expression"}:
            operator = node.child_by_field_name("operator")
            if (
                node.type == "conditional_expression"
                or operator
                and self.text(operator) in {"+", "??"}
            ):
                for field in ("left", "right", "consequence", "alternative"):
                    field_node = node.child_by_field_name(field)
                    if field_node:
                        yield from self.values(field_node, seen)
        elif node.type == "invocation_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if function is None or arguments is None:
                self.incomplete = True
                return
            name = self.text(function).rsplit(".", 1)[-1].split("<", 1)[0]
            args = arguments.named_children
            if name == "ToString":
                receiver = function.child_by_field_name("expression")
                if receiver:
                    yield from self.values(receiver, seen)
                return
            if name == "GetValueOrDefault":
                args = args[1:]
            elif name in {
                "GetBytes",
                "GetString",
                "ToBase64String",
                "FromBase64String",
                "EscapeDataString",
                "UrlEncode",
                "UrlDecode",
            }:
                args = args[:1]
            definite_call = name in {
                "GetValueOrDefault",
                "Concat",
                "GetBytes",
                "GetString",
                "ToBase64String",
                "FromBase64String",
                "EscapeDataString",
                "UrlEncode",
                "UrlDecode",
            }
            for argument in args:
                for value, definite in self.values(argument, seen):
                    yield value, definite and definite_call

    def scan(self, sensitive: bool) -> SecretSignal | None:
        review = None
        for node in self.nodes:
            literal = self.constant(node)
            candidates = [literal] if literal is not None else []
            if node.type == "interpolated_string_expression":
                candidates.extend(self.chunks(node))
            if node.type == "comment":
                signal = _literal_signal(self.text(node), comment=True)
                if signal and not signal.review:
                    return signal
                review = signal or review
            if node.type == "raw_string_literal":
                self.incomplete = True
            for candidate in candidates:
                signal = _literal_signal(candidate)
                if signal and not signal.review:
                    return signal
                review = signal or review
            target = None
            if node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                if (
                    name
                    and SENSITIVE_VARIABLE_NAME.search(self.text(name))
                    and len(node.named_children) > 1
                ):
                    target = node.named_children[-1]
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                if left and SENSITIVE_VARIABLE_NAME.search(self.text(left)):
                    target = node.child_by_field_name("right")
            elif sensitive and node.type == "return_statement" and node.named_children:
                scope = node.parent
                while scope and scope.type not in {
                    "lambda_expression",
                    "anonymous_method_expression",
                    "local_function_statement",
                }:
                    scope = scope.parent
                if scope is None:
                    target = node.named_children[0]
            if target:
                for value, definite in self.values(target):
                    signal = _literal_signal(value, sensitive=definite)
                    if signal and not signal.review:
                        return signal
                    if not definite and _literal_value(value):
                        signal = SecretSignal("literal in unresolved credential computation", True)
                    review = signal or review
        return (
            SecretSignal("C# expression syntax or inspection limit needs review", True)
            if self.incomplete
            else review
        )


def scan_secret(
    value: str, *, sensitive: bool = False, comment: bool = False
) -> SecretSignal | None:
    value = value.strip()
    if not comment and value.startswith(("@(", "@{")):
        return _Expression(value).scan(sensitive)
    return _literal_signal(value, sensitive=sensitive, comment=comment)
