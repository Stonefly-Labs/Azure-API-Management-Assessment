"""Build a fictional APIM portfolio for the public, offline product showcase."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from pathlib import Path

from apim_assess.artifacts import write_model
from apim_assess.collector.apim_core import SAFE_CUSTOM_PROPERTIES
from apim_assess.collector.sanitizer import reference_id, sanitize_policy
from apim_assess.models.adjacent import (
    AutoscaleSetting,
    DiagnosticSetting,
    Governance,
    LogAggregate,
    LogAnalytics,
    LogHotspot,
    LogLatency,
    Networking,
    NsgRule,
    PolicyState,
    PublicIpEvidence,
    ScaleProfile,
    SubnetEvidence,
    WorkspaceLogs,
)
from apim_assess.models.policy import (
    CollectionCoverage,
    GatewayMetadata,
    Inventory,
    PolicyDocument,
    ResourceMetadata,
    SubResource,
)
from apim_assess.models.snapshot import (
    CollectionWarning,
    HostCertificate,
    Instance,
    MetricPoint,
    MetricSeries,
    Region,
    ServiceSettings,
    Sku,
    Snapshot,
)
from apim_assess.models.upstream import (
    Upstream,
    UpstreamProbe,
    UpstreamRoute,
    WafConfiguration,
)

END = datetime(2026, 12, 10, tzinfo=UTC)
START = END - timedelta(days=30)
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
AI_SUBSCRIPTION = "00000000-0000-0000-0000-000000000002"
TENANT = "00000000-0000-0000-0000-000000000010"
AUTH = (
    f'<validate-azure-ad-token tenant-id="{TENANT}">'
    "<audiences><audience>api://fictional-commerce</audience></audiences>"
    "</validate-azure-ad-token>"
)
BUDGET = (
    '<rate-limit-by-key calls="300" renewal-period="60" '
    'counter-key="@(context.Subscription?.Id ?? context.Request.IpAddress)"/>'
)
PAYLOAD = '<validate-content max-size="102400" size-exceeded-action="prevent"/>'
HEADERS = (
    '<set-header name="X-Powered-By" exists-action="delete"/>'
    '<set-header name="X-AspNet-Version" exists-action="delete"/>'
)
AI_IDENTITY = '<authentication-managed-identity resource="https://cognitiveservices.azure.com"/>'
AI_BUDGET = (
    '<llm-token-limit counter-key="@(context.Subscription.Id)" '
    'tokens-per-minute="30000" estimate-prompt-tokens="false"/>'
)
AI_METRICS = '<llm-emit-token-metric namespace="fictional-ai"/>'


def inventory(instance: Instance) -> Inventory:
    assert instance.inventory is not None
    return instance.inventory


def add(instance, path, kind, *, workspace=None, gateway=None, **metadata):
    item = SubResource(
        resource_id=f"{instance.resource_id}/{path}",
        path=path,
        name=path.rsplit("/", 1)[-1],
        kind=kind,
        workspace=workspace,
        gateway=gateway,
        metadata=ResourceMetadata(**metadata),
    )
    inventory(instance).resources.append(item)
    return item


def policy(instance, path="", inbound="", *, outbound="", backend="", inherit=True):
    base = "<base/>" if path and inherit else ""
    error = '<set-status code="502" reason="Bad Gateway"/>' if not path else ""
    xml = (
        f"<policies><inbound>{base}{inbound}</inbound>"
        f"<backend>{base}{backend}</backend><outbound>{base}{outbound}</outbound>"
        f"<on-error>{base}{error}</on-error></policies>"
    )
    document = sanitize_policy(f"{instance.resource_id}/{path or 'global'}/policies/policy", xml)
    if document.status != "available":
        raise ValueError(f"Synthetic policy did not sanitize: {path}")
    inventory(instance).policies[path] = document


def fragment(instance, name, xml, *, workspace=None):
    prefix = f"{workspace}/" if workspace else ""
    key = prefix + "policyFragments/" + reference_id(name)
    document = sanitize_policy(
        f"{instance.resource_id}/{key}", f"<fragment>{xml}</fragment>", fragment=True
    )
    if document.status != "available":
        raise ValueError(f"Synthetic fragment did not sanitize: {name}")
    inventory(instance).fragments[key] = document


def backend(instance, name, *, workspace=None, ai=False, breaker=True):
    prefix = f"{workspace}/" if workspace else ""
    return add(
        instance,
        prefix + "backends/" + name,
        "backend",
        workspace=workspace,
        ai_backend="azure_openai" if ai else "other",
        api_key_credential=False,
        backend_pool=False,
        credentials_present=False,
        circuit_breaker_present=breaker,
        breaker_429=breaker if ai else None,
        breaker_retry_after=breaker if ai else None,
        validate_certificate_chain=True,
        validate_certificate_name=True,
    )


def api(
    instance,
    name,
    backend_name,
    operations,
    *,
    workspace=None,
    inbound="",
    outbound="",
    api_type="http",
    subscription=True,
    gateway=None,
):
    prefix = f"{workspace}/" if workspace else ""
    path = prefix + "apis/" + name
    add(
        instance,
        path,
        "api",
        workspace=workspace,
        gateway=gateway,
        api_type=api_type,
        protocols=["wss"] if api_type == "websocket" else ["https"],
        service_url_kind="literal",
        ai_backend="other",
        subscription_required=subscription,
        oauth_configured=True,
        version_set=api_type in {"http", "soap"},
        api_route_hash=reference_id(path),
    )
    route = f'<set-backend-service backend-id="{backend_name}"/>'
    policy(instance, path, inbound + route, outbound=outbound)
    for operation, method in operations:
        operation_path = f"{path}/operations/{operation}"
        add(instance, operation_path, "operation", workspace=workspace, method=method)
        policy(instance, operation_path)
    suffix = "tools" if api_type == "mcp" else "operations"
    inventory(instance).collections[f"{path}/{suffix}"] = CollectionCoverage(
        status="complete", count=len(operations) if suffix == "operations" else 0
    )
    return path


def new_instance(name, sku, *, environment="prod", ai=False):
    subscription = AI_SUBSCRIPTION if ai else SUBSCRIPTION
    identifier = (
        f"/subscriptions/{subscription}/resourceGroups/rg-{name}"
        f"/providers/Microsoft.ApiManagement/service/{name}"
    )
    instance = Instance(
        resource_id=identifier,
        name=name,
        environment=environment,
        environment_source="Fully synthetic public showcase; never collected from Azure",
        core_status="available",
        location="westeurope",
        sku=Sku(name=sku, capacity=2 if environment == "prod" else 1),
        zones=["1", "2"] if sku == "Premium" else [],
        additional_locations=[],
        virtual_network_type="External" if ai else "Internal",
        public_network_access="Enabled",
        private_endpoint_statuses=[],
        identity_type="SystemAssigned",
        custom_properties={key: False for key in sorted(SAFE_CUSTOM_PROPERTIES)},
        inventory=Inventory(gateway_api_version="2025-09-01-preview"),
        service_settings=ServiceSettings(
            minimum_api_version="2024-05-01",
            certificates=[
                HostCertificate(
                    endpoint="Proxy",
                    source="KeyVault",
                    expires_at=END + timedelta(days=180),
                )
            ],
            portal_enabled=True,
            portal_published=True,
            portal_signin_required=True,
            portal_signup_enabled=False,
            portal_entra_enabled=True,
            management_api_enabled=False,
        ),
    )
    fragment(instance, "caller-auth", AUTH)
    fragment(instance, "request-budget", BUDGET + PAYLOAD)
    policy(
        instance,
        inbound=(
            '<cors allow-credentials="false"><allowed-origins>'
            "<origin>https://portal.example.test</origin></allowed-origins>"
            "<allowed-methods><method>GET</method><method>POST</method>"
            "<method>PUT</method><method>PATCH</method><method>DELETE</method>"
            "</allowed-methods></cors>"
            '<include-fragment fragment-id="caller-auth"/>'
            '<include-fragment fragment-id="request-budget"/>'
        ),
        outbound=HEADERS,
        backend='<forward-request timeout="30"/>',
    )
    return instance


def governance(instance, *, scale_in=True):
    workspace = reference_id(instance.name + "-logs")
    supports_defender = instance.sku.name in {"Premium", "Developer"}
    apis = [
        item.path
        for item in inventory(instance).resources
        if item.kind == "api" and item.metadata.api_type == "http" and item.workspace is None
    ]
    instance.governance = Governance(
        diagnostics_status="complete",
        diagnostics=[
            DiagnosticSetting(
                reference=reference_id(instance.name + "-gatewaylogs"),
                gateway_logs=True,
                destination_configured=True,
                workspace=workspace,
            )
        ],
        autoscale_status="complete",
        autoscale=[
            AutoscaleSetting(
                reference=reference_id(instance.name + "-autoscale"),
                enabled=True,
                profiles=[
                    ScaleProfile(
                        minimum=2, default=2, maximum=6, increase_rules=2, decrease_rules=scale_in
                    )
                ],
            )
        ]
        if instance.environment == "prod"
        else [],
        defender_status="complete" if supports_defender else "unsupported",
        defender_plan="Standard",
        defender_api_paths=apis if supports_defender else [],
        policy_status="complete",
        policy_states=[
            PolicyState(
                assignment=reference_id("fictional-security-baseline"),
                definition=reference_id("fictional-diagnostics-policy"),
                state="Compliant",
                timestamp=END - timedelta(hours=3),
            )
        ],
    )


def telemetry(instance, *, ai=False, development=False):
    hours = 72 if development else 720
    first = END - timedelta(hours=hours)
    cpu = []
    memory = []
    requests = []
    errors = []
    client_errors = []
    successes = []
    latency = []
    for hour in range(hours):
        instant = first + timedelta(hours=hour)
        business = 1 if 8 <= instant.hour <= 18 and instant.weekday() < 5 else 0.3
        wave = (12 - abs(12 - instant.hour)) / 12
        incident = ai and hour // 24 in {20, 21, 28} and 13 <= instant.hour <= 16
        load = 9 + 4 * wave if development else 35 + 27 * business + 5 * wave
        if incident:
            load = 89 + 3 * wave
        volume = round((120 if development else 6500 if ai else 17000) * business * (1 + wave / 4))
        failures = round(volume * (0.12 if incident else 0.012 if ai else 0.002))
        rejected = round(volume * (0.018 if ai else 0.006))
        duration = round((2450 if incident else 1250 if ai else 180) + 80 * wave, 2)
        cpu.append(
            MetricPoint(timestamp=instant, average=round(load, 2), maximum=round(load + 4, 2))
        )
        memory.append(MetricPoint(timestamp=instant, average=round(45 + 17 * wave, 2), maximum=72))
        requests.append(MetricPoint(timestamp=instant, total=volume))
        errors.append(MetricPoint(timestamp=instant, total=failures))
        client_errors.append(MetricPoint(timestamp=instant, total=rejected))
        successes.append(MetricPoint(timestamp=instant, total=volume - failures - rejected))
        latency.append(
            MetricPoint(timestamp=instant, average=duration, maximum=round(duration * 2.5, 2))
        )
    api_name = "chat-completions" if ai else "orders-v1"
    secondary_api = "embeddings" if ai else "catalog-v2" if not development else "partner-preview"
    instance.metrics = [
        MetricSeries(
            name="CpuPercent_Gateway" if ai else "Capacity",
            location=instance.location,
            status="available",
            unit="Percent",
            points=cpu,
        ),
        MetricSeries(
            name="Requests",
            dimensions={"ApiId": reference_id(api_name.casefold())},
            status="available",
            unit="Count",
            points=[
                point.model_copy(update={"total": round(point.total * 0.7)}) for point in requests
            ],
        ),
        MetricSeries(
            name="Requests",
            dimensions={"ApiId": reference_id(secondary_api.casefold())},
            status="available",
            unit="Count",
            points=[
                point.model_copy(update={"total": point.total - round(point.total * 0.7)})
                for point in requests
            ],
        ),
        MetricSeries(
            name="Requests",
            dimensions={"GatewayResponseCodeCategory": "5xx"},
            status="available",
            unit="Count",
            points=errors,
        ),
        MetricSeries(
            name="Requests",
            dimensions={"GatewayResponseCodeCategory": "4xx"},
            status="available",
            unit="Count",
            points=client_errors,
        ),
        MetricSeries(
            name="Requests",
            dimensions={"GatewayResponseCodeCategory": "2xx"},
            status="available",
            unit="Count",
            points=successes,
        ),
        MetricSeries(
            name="BackendDuration",
            dimensions={"ApiId": reference_id(api_name.casefold())},
            status="available",
            unit="MilliSeconds",
            points=latency,
        ),
    ]
    if ai:
        instance.metrics.append(
            MetricSeries(
                name="MemoryPercent_Gateway", status="available", unit="Percent", points=memory
            )
        )
    if instance.sku and instance.sku.name == "Premium":
        instance.metrics.append(
            MetricSeries(
                name="Capacity",
                location="northeurope",
                status="available",
                unit="Percent",
                points=[
                    point.model_copy(
                        update={"average": round(point.average * 0.65, 2), "maximum": 54}
                    )
                    for point in cpu
                ],
            )
        )
    if development:
        instance.log_analytics = LogAnalytics(status="unavailable")
        return
    total = sum(int(point.total) for point in requests)
    failed = sum(int(point.total) for point in errors)
    workspace = reference_id(instance.name + "-logs")
    instance.log_analytics = LogAnalytics(
        status="complete",
        workspaces=[
            WorkspaceLogs(
                workspace=workspace,
                table="ApiManagementGatewayLogs",
                status="complete",
                aggregate=LogAggregate(
                    requests=total,
                    tls_known=total,
                    weak_tls=0,
                    response_known=total,
                    gateway_5xx=failed,
                    backend_known=total - failed,
                    backend_5xx=failed // 2,
                    latency_samples=total - failed,
                    backend_p95_ms=3250 if ai else 640,
                    cache_hits=0 if ai else total // 4,
                    cache_misses=0 if ai else total // 6,
                ),
                hotspots=[
                    LogHotspot(
                        api_reference=reference_id(api_name),
                        api_path=f"apis/{api_name}",
                        gateway_5xx=failed - failed // 3,
                        backend_5xx=failed // 2 - failed // 6,
                    ),
                    LogHotspot(
                        api_reference=reference_id(secondary_api),
                        api_path=f"apis/{secondary_api}",
                        gateway_5xx=failed // 3,
                        backend_5xx=failed // 6,
                    ),
                ],
                api_latency=[
                    LogLatency(
                        api_reference=reference_id(api_name),
                        api_path=f"apis/{api_name}",
                        samples=round((total - failed) * 0.7),
                        average_ms=1390 if ai else 220,
                        maximum_ms=8500 if ai else 1900,
                        p95_ms=3250 if ai else 640,
                    ),
                    LogLatency(
                        api_reference=reference_id(secondary_api),
                        api_path=f"apis/{secondary_api}",
                        samples=(total - failed) - round((total - failed) * 0.7),
                        average_ms=870 if ai else 110,
                        maximum_ms=4900 if ai else 1600,
                        p95_ms=2400 if ai else 400,
                    ),
                ],
            )
        ],
    )


def finish_inventory(instance):
    inv = inventory(instance)
    collection_names = {
        "apis": "api",
        "products": "product",
        "subscriptions": "subscription",
        "backends": "backend",
        "namedValues": "named_value",
        "certificates": "certificate",
        "diagnostics": "diagnostic",
        "loggers": "logger",
        "gateways": "gateway",
        "workspaces": "workspace",
    }
    workspaces = [item.path for item in inv.resources if item.kind == "workspace"]
    for prefix in ("", *(workspace + "/" for workspace in workspaces)):
        for collection, kind in collection_names.items():
            members = [
                item
                for item in inv.resources
                if item.kind == kind and item.workspace == (prefix.rstrip("/") or None)
            ]
            inv.collections[prefix + collection] = CollectionCoverage(
                status="complete", count=len(members)
            )
        inv.collections[prefix + "policyFragments"] = CollectionCoverage(
            status="complete",
            count=sum(key.startswith(prefix + "policyFragments/") for key in inv.fragments),
        )
        inv.collections[prefix + "gateway_apis"] = CollectionCoverage(
            status="complete",
            count=sum(
                item.kind == "api"
                and item.metadata.api_type in {"mcp", "a2a"}
                and item.workspace == (prefix.rstrip("/") or None)
                for item in inv.resources
            ),
        )
    for product, members in inv.product_apis.items():
        inv.collections[product + "/apis"] = CollectionCoverage(
            status="complete", count=len(members)
        )


def supporting_resources(instance, *, development=False):
    add(instance, "namedValues/partner-credential", "named_value", secret=True, key_vault=True)
    add(instance, "namedValues/backend-base-url", "named_value", secret=False, key_vault=False)
    add(
        instance,
        "certificates/partner-mtls",
        "certificate",
        certificate_expiry=END + timedelta(days=150),
        key_vault=True,
    )
    logger = add(instance, "loggers/application-insights", "logger", application_insights=True)
    add(
        instance,
        "diagnostics/application-insights",
        "diagnostic",
        sampling_percentage=100 if development else 25,
        always_log_errors=True,
        body_bytes=4096 if development else 0,
        logger_reference_hash=reference_id(logger.resource_id.casefold()),
    )
    add(
        instance,
        "subscriptions/partner-integration",
        "subscription",
        subscription_scope=(
            "product"
            if any(item.kind == "product" for item in inventory(instance).resources)
            else "api"
        ),
        state="active",
    )


def commerce():
    instance = new_instance("fictional-commerce-prod", "Premium")
    instance.additional_locations = [Region(location="northeurope", zones=["1", "2"], capacity=2)]
    backend(instance, "commerce-primary")
    backend(instance, "commerce-secondary")
    backend(instance, "legacy-erp", breaker=False)
    add(
        instance,
        "backends/commerce-pool",
        "backend",
        backend_pool=True,
        pool_member_count=2,
        pool_member_references=[
            reference_id(f"{instance.resource_id}/backends/commerce-{region}".casefold())
            for region in ("primary", "secondary")
        ],
    )
    orders = api(
        instance,
        "orders-v1",
        "commerce-pool",
        [
            ("list-orders", "GET"),
            ("get-order", "GET"),
            ("submit-order", "POST"),
            ("cancel", "DELETE"),
        ],
    )
    catalog = api(
        instance,
        "catalog-v2",
        "commerce-pool",
        [("list-products", "GET"), ("get-product", "GET"), ("availability", "GET")],
        inbound='<cache-lookup vary-by-developer="false" vary-by-developer-groups="false"/>',
        outbound='<cache-store duration="60"/>',
    )
    api(
        instance,
        "partner-events",
        "commerce-primary",
        [("publish-event", "POST"), ("get-status", "GET")],
    )
    legacy = api(
        instance,
        "legacy-erp",
        "legacy-erp",
        [("lookup-stock", "POST"), ("reserve-stock", "POST")],
        api_type="soap",
    )
    # One legacy operation drops the inherited controls; other operations retain them.
    policy(
        instance,
        legacy + "/operations/lookup-stock",
        '<cors allow-credentials="false"><allowed-origins><origin>*</origin>'
        '</allowed-origins></cors><set-backend-service backend-id="legacy-erp"/>',
        backend='<forward-request timeout="30"/>',
        inherit=False,
    )
    workspace = "workspaces/fulfilment"
    add(instance, workspace, "workspace")
    fragment(instance, "workspace-budget", BUDGET, workspace=workspace)
    policy(instance, workspace, '<include-fragment fragment-id="workspace-budget"/>')
    backend(instance, "warehouse", workspace=workspace)
    api(
        instance,
        "warehouse-v1",
        "warehouse",
        [("get-shipment", "GET"), ("create-shipment", "POST"), ("update-shipment", "PATCH")],
        workspace=workspace,
    )
    add(instance, "products/partners", "product", subscription_required=True, state="published")
    inventory(instance).product_apis["products/partners"] = [orders, catalog]
    policy(instance, "products/partners", '<rate-limit calls="100" renewal-period="60"/>')
    supporting_resources(instance)
    governance(instance)
    instance.networking = Networking(
        status="complete",
        subnets_status="complete",
        subnets=[
            SubnetEvidence(
                reference=reference_id("fictional-commerce-subnet-" + region),
                status="complete",
                nsg_attached=True,
                rules=[
                    NsgRule(
                        priority=100,
                        access="Allow",
                        protocol="Tcp",
                        sources=["apim"],
                        source_ports_any=True,
                        destination="subnet",
                        ports=[(3443, 3443)],
                    ),
                    NsgRule(
                        priority=110,
                        access="Allow",
                        protocol="Tcp",
                        sources=["load_balancer"],
                        source_ports_any=True,
                        destination="subnet",
                        ports=[(6390, 6390)],
                    ),
                    NsgRule(
                        priority=120,
                        access="Allow",
                        protocol="Tcp",
                        sources=["specific"],
                        source_ports_any=True,
                        destination="subnet",
                        ports=[(443, 443)],
                    ),
                    NsgRule(
                        priority=4096,
                        access="Deny",
                        protocol="*",
                        sources=["any"],
                        source_ports_any=True,
                        destination="subnet",
                        ports=[(0, 65535)],
                    ),
                ],
            )
            for region in ("westeurope", "northeurope")
        ],
    )
    instance.upstream = Upstream(
        afd=UpstreamProbe(status="complete"),
        appgw=UpstreamProbe(
            status="complete",
            candidates=2,
            routes=[
                UpstreamRoute(
                    reference=reference_id("fictional-commerce-listener-" + region),
                    provider="appgw",
                    https_only=True,
                    health_probe=True,
                    network_restricted=None,
                    waf=WafConfiguration(
                        enabled=True,
                        prevention=True,
                        managed_rules=True,
                        bot_protection=True,
                        rate_limiting=True,
                    ),
                )
                for region in ("westeurope", "northeurope")
            ],
        ),
    )
    telemetry(instance)
    finish_inventory(instance)
    return instance


def ai_gateway():
    instance = new_instance("fictional-ai-prod", "StandardV2", ai=True)
    backend(instance, "model-west", ai=True)
    backend(instance, "model-north", ai=True, breaker=False)
    backend(instance, "agent-service")
    add(
        instance,
        "backends/model-pool",
        "backend",
        backend_pool=True,
        pool_member_count=2,
        pool_member_references=[
            reference_id(f"{instance.resource_id}/backends/model-{region}".casefold())
            for region in ("west", "north")
        ],
    )
    api(
        instance,
        "chat-completions",
        "model-pool",
        [("chat", "POST"), ("responses", "POST")],
        inbound=AI_IDENTITY + AI_BUDGET + AI_METRICS,
    )
    api(
        instance,
        "embeddings",
        "model-west",
        [("embed", "POST")],
        inbound=AI_IDENTITY + AI_METRICS,
    )
    api(
        instance,
        "catalog-graphql",
        "agent-service",
        [("query", "POST")],
        api_type="graphql",
        inbound='<validate-graphql-request max-depth="8" max-size="65536"/>',
    )
    api(
        instance,
        "catalog-rest",
        "agent-service",
        [("search-products", "GET"), ("get-product", "GET")],
    )
    mcp = api(
        instance,
        "catalog-mcp",
        "agent-service",
        [],
        api_type="mcp",
        gateway=GatewayMetadata(mode="rest_backed", endpoint_count=2),
    )
    for name in ("search-products", "get-product"):
        operation = f"apis/catalog-rest/operations/{name}"
        add(
            instance,
            f"{mcp}/tools/{name}",
            "mcp_tool",
            gateway=GatewayMetadata(backing_operation_path=operation),
        )
    inventory(instance).collections[mcp + "/tools"].count = 2
    unprotected_mcp = api(
        instance,
        "inventory-mcp",
        "agent-service",
        [],
        api_type="mcp",
        gateway=GatewayMetadata(
            mode="passthrough",
            transport="streamable",
            endpoint_count=1,
            backend_reference_hash=reference_id(
                f"{instance.resource_id}/backends/agent-service".casefold()
            ),
        ),
    )
    # Outbound managed identity is not caller authentication.
    policy(
        instance,
        unprotected_mcp,
        BUDGET + AI_IDENTITY + '<set-backend-service backend-id="agent-service"/>',
        inherit=False,
    )
    api(
        instance,
        "support-agent",
        "agent-service",
        [("rpc", "POST")],
        api_type="a2a",
        gateway=GatewayMetadata(
            transport="jsonrpc",
            runtime_url_kind="literal",
            agent_card_url_kind="literal",
            runtime_path_hash=reference_id("fictional-agent-rpc"),
            agent_card_path_hash=reference_id("fictional-agent-card"),
        ),
    )
    supporting_resources(instance)
    governance(instance, scale_in=False)
    instance.service_settings.certificates[0].expires_at = END + timedelta(days=14)
    instance.networking = Networking(
        status="complete",
        subnets_status="complete",
        public_ips=[
            PublicIpEvidence(
                reference=reference_id("fictional-ai-public-ip"),
                status="complete",
                ddos_mode="Disabled",
            )
        ],
    )
    instance.upstream = Upstream(
        appgw=UpstreamProbe(status="complete"),
        afd=UpstreamProbe(
            status="complete",
            candidates=1,
            routes=[
                UpstreamRoute(
                    reference=reference_id("fictional-ai-front-door-route"),
                    provider="afd",
                    front_door_id="00000000-0000-0000-0000-000000000020",
                    https_only=True,
                    health_probe=True,
                    network_restricted=False,
                    waf=WafConfiguration(
                        enabled=True,
                        prevention=False,
                        managed_rules=True,
                        bot_protection=False,
                        rate_limiting=False,
                    ),
                )
            ],
        ),
    )
    telemetry(instance, ai=True)
    finish_inventory(instance)
    return instance


def development():
    instance = new_instance("fictional-integration-dev", "Developer", environment="non-prod")
    instance.virtual_network_type = "None"
    instance.identity_type = "None"
    policy(instance, backend="<forward-request/>")
    backend(instance, "sandbox")
    api(
        instance,
        "orders-v1",
        "sandbox",
        [("list-orders", "GET"), ("submit-order", "POST")],
        inbound=AUTH + BUDGET + PAYLOAD,
    )
    preview = api(
        instance,
        "partner-preview",
        "sandbox",
        [("test-order", "POST"), ("check-order", "GET")],
        subscription=False,
    )
    add(
        instance,
        "apis/partner-preview/operations/unreadable-operation",
        "operation",
        method="PUT",
    )
    inventory(instance).policies[preview + "/operations/unreadable-operation"] = PolicyDocument(
        source=instance.resource_id + "/" + preview + "/operations/unreadable-operation",
        status="unavailable",
        error_code="FORBIDDEN",
    )
    api(
        instance,
        "notifications",
        "sandbox",
        [],
        api_type="websocket",
    )
    supporting_resources(instance, development=True)
    governance(instance)
    instance.governance.defender_status = "unavailable"
    instance.governance.defender_plan = None
    instance.governance.defender_api_paths = []
    instance.governance.policy_status = "unavailable"
    instance.governance.policy_states = []
    instance.networking = Networking(status="unavailable")
    instance.upstream = Upstream(
        afd=UpstreamProbe(status="disabled"),
        appgw=UpstreamProbe(status="disabled"),
    )
    telemetry(instance, development=True)
    finish_inventory(instance)
    inventory(instance).collections[preview + "/operations"].status = "partial"
    inventory(instance).collections[preview + "/operations"].count = 3
    return instance


def build_snapshot() -> Snapshot:
    instances = [commerce(), ai_gateway(), development()]
    warnings = [
        CollectionWarning(
            module="core",
            resource_id=instance.resource_id,
            code="SYNTHETIC_SHOWCASE",
            message=(
                "Entirely fictional example, generated offline. No Azure resource was "
                "contacted; all configuration, identities and traffic are invented."
            ),
        )
        for instance in instances
    ]
    dev = instances[2]
    warnings.extend(
        CollectionWarning(
            module=module,
            resource_id=dev.resource_id,
            code=code,
            message=message,
        )
        for module, code, message in (
            (
                "metrics",
                "SYNTHETIC_PARTIAL_METRICS",
                "Only the last 72 hourly samples are present in the 30-day window; "
                "missing days are not zero traffic.",
            ),
            (
                "policies",
                "SYNTHETIC_PERMISSION_GAP",
                "One operation policy could not be read, and its operation listing is partial.",
            ),
            (
                "governance",
                "SYNTHETIC_PERMISSION_GAP",
                "Defender plan and Azure Policy reads were denied in this fictional scenario.",
            ),
            (
                "log_analytics",
                "SYNTHETIC_QUERY_DENIED",
                "The fictional identity cannot query the development Log Analytics workspace.",
            ),
            (
                "networking",
                "SYNTHETIC_PERMISSION_GAP",
                "Adjacent networking reads were denied in this fictional scenario.",
            ),
        )
    )
    return Snapshot.model_validate(
        Snapshot(
            collected_at=END + timedelta(minutes=10),
            telemetry_start=START,
            telemetry_end=END,
            instances=instances,
            collection_warnings=warnings,
        ).model_dump()
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    write_model(args.output, build_snapshot())
