"""
SOC Copilot - Incident Relationship Graph Generator
Creates node/link data for the interactive SVG relationship graph frontend.
"""
from typing import List, Dict, Any
from backend_python.logger import logger


def generate_relationship_graph(
    incident_id: str,
    incident_title: str,
    iocs: List[Dict[str, Any]],
    logs: List[Dict[str, Any]],
    affected_hosts: List[str] = None,
) -> Dict[str, list]:
    """
    Generate nodes and links for incident relationship graph.
    Returns: { nodes: [...], links: [...] }
    """
    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    seen_ids = set()

    def add_node(node_id: str, label: str, node_type: str, details: str = "",
                  reputation: str = "unknown"):
        if node_id not in seen_ids:
            seen_ids.add(node_id)
            nodes.append({
                "id": node_id,
                "label": label,
                "type": node_type,
                "reputation": reputation,
                "details": details,
            })

    def add_link(source: str, target: str, relation: str = "related"):
        links.append({"source": source, "target": target, "relation": relation})

    # Root incident node
    add_node("incident", incident_id, "incident", incident_title)

    # Users from logs
    users = set()
    for log in logs:
        uname = log.get("username", "").strip()
        if uname and uname != "system" and uname != "root":
            users.add(uname)

    for user in users:
        uid = f"user:{user}"
        add_node(uid, user, "user", "Target logon identity")
        add_link("incident", uid, "targets")

    # Host nodes
    if affected_hosts:
        for host in affected_hosts:
            hid = f"host:{host}"
            add_node(hid, host, "host", f"Affected host: {host}")
            add_link("incident", hid, "affects")
    else:
        # Default host
        add_node("host:DC-01", "DC-01", "host", "Core Active Directory Domain Controller")
        add_link("incident", "host:DC-01", "affects")

    # IOC nodes
    for idx, ioc in enumerate(iocs):
        ioc_type = ioc.get("type", "unknown")
        ioc_value = ioc.get("value", "")
        if not ioc_value:
            continue
        ioc_id = f"ioc:{ioc_type}:{idx}"
        add_node(
            ioc_id,
            ioc_value[:40],
            ioc_type.lower(),
            ioc.get("findings", ""),
            ioc.get("reputation", "unknown"),
        )
        rel = "exhibits_threat" if ioc.get("reputation") == "malicious" else "contains_ioc"
        add_link("incident", ioc_id, rel)

    logger.info("GRAPH_GEN", f"Generated graph with {len(nodes)} nodes and {len(links)} links")
    return {"nodes": nodes, "links": links}
