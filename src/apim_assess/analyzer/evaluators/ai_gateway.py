from __future__ import annotations

from apim_assess.analyzer.evaluators.checks import Check, Context, combine
from apim_assess.analyzer.evaluators.policy import backend_routes, guaranteed
from apim_assess.analyzer.policy_resolver import (
    gateway_inventory_complete,
    inventory_complete,
    resolve,
    walk,
)
from apim_assess.collector.sanitizer import (
    COGNITIVE_AUDIENCE,
    DYNAMIC,
    LITERAL_URL,
    REDACTED,
    REFERENCE,
    reference_id,
)
from apim_assess.collector.telemetry import CLASSIC, V2
from apim_assess.models.findings import Evaluation, Evidence, Outcome
from apim_assess.models.policy import ControlState, EffectivePolicy, PolicyNode, SubResource

AI_KINDS = {"azure_openai", "llm"}
TOKEN_POLICIES = {"llm-token-limit", "azure-openai-token-limit"}
METRIC_POLICIES = {"llm-emit-token-metric", "azure-openai-emit-token-metric"}


def _positive(value: str | None) -> bool:
    return bool(value and value.isdigit() and int(value) > 0)


def _routes(view: EffectivePolicy) -> set[tuple[str | None, str]]:
    def mark(nodes: list[PolicyNode]) -> list[PolicyNode]:
        result = []
        for node in nodes:
            attributes = dict(node.attributes)
            if node.tag == "set-backend-service" and "base-url" in attributes:
                attributes["backend-id"] = "__AI_" + attributes.get("ai-backend-kind", "unknown")
            result.append(
                node.model_copy(update={"attributes": attributes, "children": mark(node.children)})
            )
        return result

    return backend_routes(
        view.model_copy(
            update={"sections": {section: mark(nodes) for section, nodes in view.sections.items()}}
        )
    )


def _backend_leaves(
    backend: SubResource, by_id: dict[str, SubResource], seen: frozenset[str] = frozenset()
) -> list[SubResource | None]:
    if backend.resource_id.casefold() in seen:
        return [None]
    if backend.metadata.backend_pool is not True:
        return [backend]
    members = backend.metadata.pool_member_references
    if not members:
        return [None]
    result: list[SubResource | None] = []
    for member in members:
        item = by_id.get(member)
        if item is None:
            result.append(None)
        else:
            result.extend(_backend_leaves(item, by_id, seen | {backend.resource_id.casefold()}))
    return result


def _selected(ctx: Context, view: EffectivePolicy) -> tuple[set[str], list[SubResource | None]]:
    apis = {item.path: item for item in ctx.resources("api")}
    backends = {
        (item.workspace, reference_id(item.name)): item for item in ctx.resources("backend")
    }
    by_id = {reference_id(item.resource_id.casefold()): item for item in ctx.resources("backend")}
    kinds: set[str] = set()
    selected: list[SubResource | None] = []
    for workspace, route in sorted(_routes(view), key=lambda item: (item[0] or "", item[1])):
        if route.startswith("__AI_"):
            kinds.add(route.removeprefix("__AI_"))
        elif route == LITERAL_URL:
            kinds.add(apis[view.api_path].metadata.ai_backend or "unknown")
        else:
            backend = backends.get((workspace, route))
            selected.append(backend)
            if backend is None:
                kinds.add("unknown")
            else:
                kinds.update(
                    item.metadata.ai_backend or "unknown" if item else "unknown"
                    for item in _backend_leaves(backend, by_id)
                )
    return kinds or {"unknown"}, selected


def _unknown_route_reasons(
    ctx: Context, view: EffectivePolicy, selected: list[SubResource | None]
) -> list[str]:
    nodes = list(walk(view.sections["inbound"] + view.sections["backend"]))
    reasons: list[str] = []
    if any(
        node.tag == "set-backend-service" and node.attributes.get("base-url") == REFERENCE
        for node in nodes
    ):
        reasons.append(
            "set-backend-service base-url uses a Named Value ({{...}}) whose value is not read"
        )
    if any(
        node.tag == "set-backend-service" and node.attributes.get("base-url") == DYNAMIC
        for node in nodes
    ):
        reasons.append("set-backend-service base-url uses a policy expression")
    if any(
        node.tag == "set-backend-service"
        and "base-url" in node.attributes
        and node.attributes.get("ai-backend-kind", "unknown") == "unknown"
        and node.attributes.get("base-url") not in {REFERENCE, DYNAMIC}
        for node in nodes
    ):
        reasons.append("set-backend-service base-url is non-literal or redacted")
    if any(
        node.tag == "set-backend-service"
        and "base-url" not in node.attributes
        and node.attributes.get("backend-id") in {None, DYNAMIC, REFERENCE, REDACTED}
        for node in nodes
    ):
        reasons.append("set-backend-service backend-id is dynamic or unresolved")
    if any(node.tag == "unrecognized-policy" for node in nodes):
        reasons.append("policy contains an unrecognized tag")
    if any(node.tag == "unresolved-policy" for node in nodes) or view.issues:
        reasons.append("policy inheritance or fragment resolution is incomplete")
    routes = _routes(view)
    backends = {
        (item.workspace, reference_id(item.name)): item for item in ctx.resources("backend")
    }
    by_id = {reference_id(item.resource_id.casefold()): item for item in ctx.resources("backend")}
    backend_routes_ref = [
        backends.get((workspace, route)) for workspace, route in routes if route.startswith("ref_")
    ]
    if any(item is None for item in backend_routes_ref) or any(
        leaf is None or (leaf.metadata.ai_backend or "unknown") == "unknown"
        for item in backend_routes_ref
        if item
        for leaf in _backend_leaves(item, by_id)
    ):
        reasons.append("referenced backend target URL is dynamic or unresolved")
    apis = {item.path: item for item in ctx.resources("api")}
    api = apis.get(view.api_path)
    if (None, DYNAMIC) in routes and view.service_url_kind != "literal":
        reasons.append("API serviceUrl is empty or non-literal")
    elif (None, LITERAL_URL) in routes and (
        api is None or (api.metadata.ai_backend or "unknown") == "unknown"
    ):
        reasons.append("API serviceUrl target could not be classified")
    if not reasons:
        reasons.append("effective backend route target could not be statically resolved")
    return list(dict.fromkeys(reasons))


def _token(node: PolicyNode) -> bool | None:
    if node.tag not in TOKEN_POLICIES:
        return False
    attrs = node.attributes
    rate = _positive(attrs.get("tokens-per-minute"))
    quota = _positive(attrs.get("token-quota")) and attrs.get("token-quota-period") in {
        "Hourly",
        "Daily",
        "Weekly",
        "Monthly",
        "Yearly",
    }
    if attrs.get("estimate-prompt-tokens") not in {"true", "false"}:
        return None
    if not attrs.get("counter-key"):
        return None
    return True if rate or quota else None


def _managed_identity(ctx: Context, view: EffectivePolicy) -> ControlState:
    def managed(node: PolicyNode) -> bool | None:
        if node.tag != "authentication-managed-identity":
            return False
        attrs = node.attributes
        return (
            True
            if attrs.get("resource") == COGNITIVE_AUDIENCE
            and attrs.get("ignore-error", "false") == "false"
            and "output-token-variable-name" not in attrs
            and "client-id" not in attrs
            and "SystemAssigned" in (ctx.instance.identity_type or "")
            else None
        )

    nodes = view.sections["inbound"] + view.sections["backend"]
    state = guaranteed(nodes, managed)
    if any(
        node.attributes.get("ai-api-key") == "true"
        or node.tag == "set-header"
        and (
            node.attributes.get("name") == "authorization"
            or node.attributes.get("name") in {"api-key", "x-api-key"}
            and node.attributes.get("exists-action", "override") != "delete"
        )
        or node.tag == "set-query-parameter"
        and node.attributes.get("exists-action", "override") != "delete"
        for node in walk(nodes)
    ):
        return "unknown"
    return state


def _pool(ctx: Context, selected: list[SubResource | None]) -> Outcome:
    by_id = {reference_id(item.resource_id.casefold()): item for item in ctx.resources("backend")}
    if not selected or any(item is None for item in selected):
        return "unknown"
    outcomes: list[Outcome] = []
    for item in selected:
        if item is None:
            continue
        if item.metadata.backend_pool is False:
            outcomes.append("fail")
            continue
        members = item.metadata.pool_member_references
        if item.metadata.backend_pool is None or members is None:
            outcomes.append("unknown")
            continue
        if len(set(members)) < 2:
            outcomes.append("fail")
            continue
        for member in members:
            backend = by_id.get(member)
            if backend is None or backend.metadata.backend_pool is not False:
                outcomes.append("unknown")
            else:
                states = (backend.metadata.breaker_429, backend.metadata.breaker_retry_after)
                outcomes.append(
                    "fail" if False in states else "unknown" if None in states else "pass"
                )
    return "fail" if "fail" in outcomes else "unknown" if "unknown" in outcomes else "pass"


def _ai(ctx: Context, check: str) -> Evaluation:
    observations: list[tuple[Outcome, Evidence]] = []
    backends_complete = ctx.complete("backends")
    target_kinds = {"azure_openai"} if check in {"identity", "pool"} else AI_KINDS
    target_label = "Azure OpenAI" if check in {"identity", "pool"} else "LLM"
    all_apis: set[str] = set()
    unknown_apis: set[str] = set()
    has_target_endpoint = False
    instance_route_reasons: list[str] = []
    for view in ctx.views:
        if (
            view.api_type in {"mcp", "a2a"}
            or "Protocol outside HTTP policy coverage" in view.issues
        ):
            observations.append(
                (
                    "not_applicable",
                    Evidence(
                        source="effective_policy",
                        detail=f"{view.api_path}; MCP/A2A does not itself establish an LLM route.",
                        api_path=view.api_path,
                    ),
                )
            )
            continue
        all_apis.add(view.api_path)
        kinds, selected = _selected(ctx, view)
        if kinds & target_kinds:
            has_target_endpoint = True
        outcome: Outcome
        if kinds == {"other"}:
            outcome = "not_applicable"
        elif view.issues or "unknown" in kinds or not kinds <= AI_KINDS:
            outcome = "unknown"
        elif check in {"identity", "pool"} and kinds != {"azure_openai"}:
            # Third-party LLM services generally cannot accept an Azure managed identity.
            outcome = "not_applicable"
        elif ctx.instance.sku is None:
            outcome = "unknown"
        elif ctx.instance.sku.name not in CLASSIC | V2 | {"Consumption"}:
            outcome = "unsupported"
        elif check in {"token", "pool"} and ctx.instance.sku.name == "Consumption":
            outcome = "unsupported"
        elif check == "identity" and view.workspace:
            outcome = "unsupported"
        elif check == "pool":
            outcome = (
                "fail"
                if any(
                    route == LITERAL_URL or route.startswith("__AI_") for _, route in _routes(view)
                )
                else _pool(ctx, selected)
            )
        else:
            if check == "token":
                state = guaranteed(view.sections["inbound"], _token)
            elif check == "identity":
                state = _managed_identity(ctx, view)
                if any(route == LITERAL_URL for _, route in _routes(view)):
                    api = next(item for item in ctx.resources("api") if item.path == view.api_path)
                    if api.metadata.api_key_credential is True:
                        state = "absent"
                    elif state == "present" and api.metadata.api_key_credential is None:
                        state = "unknown"
                by_id = {
                    reference_id(item.resource_id.casefold()): item
                    for item in ctx.resources("backend")
                }
                leaves = [
                    leaf for item in selected if item for leaf in _backend_leaves(item, by_id)
                ]
                if any(item and item.metadata.api_key_credential is True for item in leaves):
                    state = "absent"
                elif state == "present" and any(
                    item is None or item.metadata.api_key_credential is None for item in leaves
                ):
                    state = "unknown"
            else:
                state = guaranteed(
                    view.sections["inbound"],
                    lambda node: (
                        (
                            True
                            if node.attributes.get("namespace")
                            not in {None, "", DYNAMIC, REFERENCE, REDACTED}
                            else None
                        )
                        if node.tag in METRIC_POLICIES
                        else False
                    ),
                )
                loggers = ctx.resources("logger")
                if state == "present" and not any(
                    item.workspace == view.workspace and item.metadata.application_insights is True
                    for item in loggers
                ):
                    state = "unknown"
            outcomes: dict[ControlState, Outcome] = {
                "present": "pass",
                "absent": "fail",
                "unknown": "unknown",
                "not_applicable": "not_applicable",
            }
            outcome = outcomes[state]
        reason_suffix = ""
        if outcome == "unknown" and not (kinds & target_kinds):
            unknown_apis.add(view.api_path)
            route_reasons = _unknown_route_reasons(ctx, view, selected)
            for item in route_reasons:
                if item not in instance_route_reasons:
                    instance_route_reasons.append(item)
            reason_suffix = (
                f"; reason=no recognized {target_label} endpoint detected, "
                f"but {'; '.join(route_reasons)}"
            )
        observations.append(
            (
                outcome,
                Evidence(
                    source="effective_policy",
                    detail=f"{view.operation_path or view.api_path}; "
                    f"context={view.product_path or 'non-product'}; "
                    f"detected_endpoint_kinds={','.join(sorted(kinds))}; {check}={outcome}; "
                    f"referenced_backends={len(selected)}{reason_suffix}",
                    api_path=view.api_path,
                ),
            )
        )
    summaries = {
        "token": (
            "Recognized LLM endpoints require an effective positive fixed token rate or quota. "
            "Dynamic budgets stay unknown; counters are gateway-local, "
            "not a global spending guarantee."
        ),
        "identity": (
            "Azure OpenAI contexts require unconditional managed identity for the Cognitive "
            "Services audience, without static backend API-key credentials. "
            "Third-party LLM authentication is not prescribed."
        ),
        "pool": (
            "Azure OpenAI routes require a referenced pool with at least two distinct collected "
            "members, each with a positive 429 breaker accepting Retry-After. "
            "Configuration is not failover proof."
        ),
        "metric": (
            "Recognized LLM contexts require effective token metric emission and an "
            "Application Insights logger. This is not proof of ingestion, custom-metric "
            "enablement, token accuracy or chargeback completeness."
        ),
    }
    complete = inventory_complete(ctx.instance.inventory) and backends_complete
    evaluation = combine(
        observations,
        complete=complete,
        summary=summaries[check],
    )
    if evaluation.outcome == "unknown" and not has_target_endpoint:
        if unknown_apis and instance_route_reasons:
            prefix = (
                f"No recognized {target_label} endpoints were statically detected on this "
                f"instance, but applicability could not be ruled out for "
                f"{len(unknown_apis)} of {len(all_apis)} APIs "
                f"({'; '.join(instance_route_reasons)}). "
            )
        else:
            prefix = (
                f"No recognized {target_label} endpoints were statically detected on this "
                "instance, and incomplete inventory prevents ruling out applicability. "
            )
        evaluation.summary = prefix + summaries[check]
    return evaluation


def graphql(ctx: Context) -> Evaluation:
    apis = {item.path: item for item in ctx.resources("api")}
    observations: list[tuple[Outcome, Evidence]] = []
    for view in resolve(ctx.instance, include_graphql=True):
        api = apis[view.api_path]
        if api.metadata.api_type != "graphql":
            outcome: Outcome = (
                "unknown"
                if api.metadata.api_type is None and not view.http_gateway_only
                else "not_applicable"
            )
        elif view.workspace:
            # The policy reference and gateway support matrix disagree about workspace support.
            outcome = "unsupported"
        elif view.issues:
            outcome = "unknown"
        else:

            def validate(node: PolicyNode) -> bool | None:
                if node.tag != "validate-graphql-request":
                    return False
                if node.scope != "" and not any(
                    part in {"apis", "products", "workspaces"} for part in node.scope.split("/")
                ):
                    return None
                if "/operations/" in node.scope:
                    return None
                size = node.attributes.get("max-size")
                depth = node.attributes.get("max-depth", "6")
                return (
                    True
                    if _positive(size) and int(size or "0") <= 102400 and _positive(depth)
                    else None
                )

            state = guaranteed(view.sections["inbound"], validate)
            outcome = "pass" if state == "present" else "fail" if state == "absent" else "unknown"
        observations.append(
            (
                outcome,
                Evidence(
                    source="effective_policy",
                    detail=f"{view.api_path}; GraphQL size/depth protection={outcome}; "
                    f"context={view.product_path or 'non-product'}",
                    api_path=view.api_path,
                ),
            )
        )
    return combine(
        observations,
        complete=inventory_complete(ctx.instance.inventory),
        summary="GraphQL request validation needs a positive max-size up to 100 KiB and a positive "
        "max-depth (documented default 6). Resolver field authorization is not assessed; "
        "conflicting workspace support documentation is treated as unsupported.",
    )


def mcp_oauth(ctx: Context) -> Evaluation:
    apis = {item.path: item for item in ctx.resources("api") if item.metadata.api_type == "mcp"}
    inventory = ctx.instance.inventory
    memberships = [
        inventory.collections.get(product.path + "/apis")
        for product in ctx.resources("product")
        if inventory is not None
    ]
    complete = (
        gateway_inventory_complete(inventory)
        and ctx.complete("products")
        and all(item is not None and item.status == "complete" for item in memberships)
    )
    observations: list[tuple[Outcome, Evidence]] = []
    for view in ctx.views:
        api = apis.get(view.api_path)
        if api is None:
            continue
        outcome: Outcome
        state: ControlState = "unknown"
        if api.workspace or ctx.instance.sku and ctx.instance.sku.name == "Consumption":
            outcome = "unsupported"
        elif ctx.instance.sku is None:
            outcome = "unknown"
        elif ctx.instance.sku.name not in CLASSIC | V2:
            outcome = "unsupported"
        elif not complete:
            outcome = "unknown"
        else:
            has_validator = any(
                node.tag in {"validate-jwt", "validate-azure-ad-token"}
                for node in walk(view.sections["inbound"])
            )

            def validate(node: PolicyNode, *, has_validator: bool = has_validator) -> bool | None:
                if node.tag in {"validate-jwt", "validate-azure-ad-token"}:
                    return (
                        True
                        if node.attributes.get("oauth-validator-configured") == "true"
                        else None
                    )
                if has_validator and node.tag in {
                    "set-header",
                    "set-query-parameter",
                    "authentication-basic",
                    "authentication-managed-identity",
                    "set-variable",
                }:
                    return None
                return False

            state = guaranteed(view.sections["inbound"], validate)
            outcome = "pass" if state == "present" else "fail" if state == "absent" else "unknown"
        sources = sorted({node.source for node in walk(view.sections["inbound"])})
        validators = sorted(
            {
                node.tag
                for node in walk(view.sections["inbound"])
                if node.tag in {"validate-jwt", "validate-azure-ad-token"}
            }
        )
        tools = [
            tool.path
            for tool in ctx.resources("mcp_tool")
            if tool.path.startswith(api.path + "/tools/")
        ]
        observations.append(
            (
                outcome,
                Evidence(
                    source="effective_policy",
                    api_path=api.path,
                    detail=f"{api.path}; context={view.product_path or 'non-product'}; "
                    f"MCP incoming OAuth={state}; validators={','.join(validators) or 'none'}; "
                    f"tools={','.join(tools) or 'none observed'}; "
                    f"sources={','.join(sources) or 'no local policy'}; "
                    f"issues={'; '.join(view.issues) or 'none'}",
                ),
            )
        )
    evaluation = combine(
        observations,
        complete=complete,
        summary=(
            "MCP should be secured using OAuth 2.0. No effective validate-jwt or "
            "validate-azure-ad-token policy was found for an assessed MCP endpoint."
        ),
    )
    if evaluation.outcome == "pass":
        evaluation.summary = (
            "All collected MCP entry-point contexts have configured incoming OAuth token "
            "validation. This does not certify OAuth discovery, PKCE or runtime enforcement."
        )
    elif evaluation.outcome == "unknown":
        evaluation.summary = (
            "MCP OAuth protection could not be verified. Collect complete native inventory "
            "and effective policies, and verify issuer/tenant, signature/expiry and "
            "audience/client restrictions. Unavailable evidence is not confirmed absence."
        )
    elif evaluation.outcome == "not_applicable":
        evaluation.summary = "Complete native inventory contains no MCP servers."
    elif evaluation.outcome == "unsupported":
        evaluation.summary = (
            "MCP OAuth assessment is unsupported for the collected gateway scope/SKU."
        )
    return evaluation


AI_CHECKS: dict[str, Check] = {
    "ai_token_limit": lambda ctx: _ai(ctx, "token"),
    "ai_managed_identity": lambda ctx: _ai(ctx, "identity"),
    "ai_resilient_pool": lambda ctx: _ai(ctx, "pool"),
    "ai_token_metrics": lambda ctx: _ai(ctx, "metric"),
    "graphql_validation": graphql,
    "mcp_oauth": mcp_oauth,
}
