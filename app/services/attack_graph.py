"""Build a small evidence-backed relationship graph from the demo analysis.

Only relationships directly supported by event fields are marked observed.
Temporal and analytical links are marked derived. We deliberately do not infer
that a policy grants access to a resource because policy documents are absent.
"""
from hashlib import sha1
from app.models.events import SecurityEvent, Finding, Incident, GraphNode, GraphEdge


def _id(prefix: str, value: str) -> str:
    return f"{prefix}:{sha1(value.encode()).hexdigest()[:12]}"


def build_attack_graph(events: list[SecurityEvent], findings: list[Finding], incidents: list[Incident]):
    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}

    def add_node(node: GraphNode):
        nodes[node.node_id] = node

    def add_edge(source: str, target: str, relationship: str, evidence: list[str],
                 confidence: float, basis: str, explanation: str):
        raw = f"{source}|{target}|{relationship}|{','.join(evidence)}"
        edge_id = _id("edge", raw)
        edges[edge_id] = GraphEdge(
            edge_id=edge_id, source=source, target=target,
            relationship=relationship, evidence_event_ids=evidence,
            confidence=confidence, basis=basis, explanation=explanation,
        )

    for event in events:
        account_id = _id("account", event.account_id)
        identity_key = f"{event.account_id}|{event.actor}"
        identity_id = _id("identity", identity_key)
        event_node_id = _id("event", event.event_id)
        add_node(GraphNode(node_id=account_id, node_type="account", label=event.account_id,
                           properties={"account_id": event.account_id, "region": event.region}))
        add_node(GraphNode(node_id=identity_id, node_type="identity", label=event.actor,
                           properties={"actor": event.actor, "account_id": event.account_id,
                                    "source_ip": event.source_ip}))
        add_node(GraphNode(node_id=event_node_id, node_type="event", label=event.event_name,
                           properties={"event_id": event.event_id, "timestamp": event.timestamp.isoformat(),
                                        "outcome": event.outcome, "region": event.region,
                                        "resource_id": event.resource_id,
                                        "synthetic": True}))
        add_edge(account_id, identity_id, "CONTAINS_IDENTITY", [event.event_id], 1.0, "observed",
                 "The event's account_id and actor fields identify this account/actor association.")
        add_edge(identity_id, event_node_id, "PERFORMED_EVENT", [event.event_id], 1.0, "observed",
                 "The event actor field names this identity as the event actor.")

        if event.event_name == "CreateAccessKey":
            key_id = _id("access-key", event.event_id)
            add_node(GraphNode(node_id=key_id, node_type="access_key", label="Access key created",
                               properties={"source_event_id": event.event_id,
                                            "approval_marker": bool(event.metadata.get("approved_change"))}))
            add_edge(event_node_id, key_id, "CREATED_CREDENTIAL", [event.event_id], 1.0, "observed",
                     "The event name is CreateAccessKey; key material is not stored in this graph.")

        if event.event_name in {"PutUserPolicy", "AttachUserPolicy"}:
            permission_id = _id("permission-change", event.event_id)
            add_node(GraphNode(node_id=permission_id, node_type="permission_change",
                               label="IAM policy change", properties={
                                   "source_event_id": event.event_id,
                                   "event_name": event.event_name,
                                   "policy_document_available": False,
                                   "approval_marker": bool(event.metadata.get("approved_change")),
                                   "change_ticket": event.metadata.get("change_ticket"),
                               }))
            add_edge(event_node_id, permission_id, "RECORDED_POLICY_CHANGE", [event.event_id], 1.0, "observed",
                     "The event records an IAM policy mutation; the policy contents are not available in this demo.")

        if event.resource_id:
            resource_id = _id("resource", event.resource_id)
            add_node(GraphNode(node_id=resource_id, node_type="resource", label=event.resource_id,
                               properties={"resource_id": event.resource_id,
                                            "data_sensitivity": event.metadata.get("data_sensitivity", "unknown")}))
            add_edge(event_node_id, resource_id, "REFERENCES_RESOURCE", [event.event_id], 1.0, "observed",
                     "The event resource_id field identifies this resource.")
            if event.event_name in {"GetObject", "GetObjectAttributes"}:
                add_edge(identity_id, resource_id, "ACCESSED_RESOURCE", [event.event_id], 1.0, "observed",
                         "The event actor and resource_id fields associate this actor with the recorded object-access event.")

    # Temporal edges are derived from timestamps, not causal proof.
    by_identity: dict[str, list[SecurityEvent]] = {}
    for event in events:
        by_identity.setdefault(_id("identity", f"{event.account_id}|{event.actor}"), []).append(event)
    for identity_id, actor_events in by_identity.items():
        actor_events.sort(key=lambda x: x.timestamp)
        for earlier, later in zip(actor_events, actor_events[1:]):
            add_edge(_id("event", earlier.event_id), _id("event", later.event_id),
                     "PRECEDED_IN_TIME", [earlier.event_id, later.event_id], 0.95, "derived",
                     "The first event timestamp is earlier than the second; ordering alone does not establish causation.")

    for finding in findings:
        finding_node_id = _id("finding", finding.finding_id)
        add_node(GraphNode(node_id=finding_node_id, node_type="finding", label=finding.title,
                           properties={"finding_id": finding.finding_id, "rule_id": finding.rule_id,
                                        "severity": finding.severity, "risk_score": finding.risk_score,
                                        "confidence": finding.confidence}))
        for event_id in finding.evidence_event_ids:
            add_edge(_id("event", event_id), finding_node_id, "SUPPORTS_FINDING", [event_id],
                     finding.confidence, "derived",
                     "The detector explicitly lists this event as evidence for the finding.")

    for incident in incidents:
        incident_node_id = _id("incident", incident.incident_id)
        add_node(GraphNode(node_id=incident_node_id, node_type="incident", label=incident.title,
                           properties={"incident_id": incident.incident_id, "severity": incident.severity,
                                        "risk_score": incident.risk_score, "confidence": incident.confidence,
                                        "status": incident.status}))
        for finding_id in incident.finding_ids:
            add_edge(_id("finding", finding_id), incident_node_id, "GROUPED_IN_INCIDENT", [],
                     incident.confidence, "derived",
                     "The correlation engine grouped this finding into the incident.")

    return list(nodes.values()), list(edges.values())
