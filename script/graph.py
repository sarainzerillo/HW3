import networkx as nx

from copy import deepcopy

from config import PRIVILEGE_LEVELS

from priviledges import (
    precondition,
    postcondition,
    has_required_privilege
)

def get_hosts(data):

    return {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

def is_reachable(data, source, destination, port):

    hosts = get_hosts(data)

    if destination not in hosts:
        raise ValueError(f"Unknown destination: {destination}")

    if source == "internet":
        src_zone = "internet"

    elif source in hosts:
        src_zone = hosts[source]["zone"]

    else:
        raise ValueError(f"Unknown source: {source}")

    dst_zone = hosts[destination]["zone"]

    if port == 0:
        return False

    service_exists = any(
        service["port"] == port
        for service in hosts[destination]["services"]
    )

    if not service_exists:
        return False

    allowed = False

    for rule in data["network"]["firewall_rules"]:

        if rule["src_zone"] != src_zone:
            continue

        if rule["dst_zone"] != dst_zone:
            continue

        if rule["src_host"] not in ("*", source):
            continue

        if rule["dst_host"] not in ("*", destination):
            continue

        if port not in rule["ports"]:
            continue

        if rule["action"] == "deny":
            return False

        if rule["action"] == "allow":
            allowed = True

    return allowed

def get_service_port(host, service_name):

    for service in host["services"]:

        if service["name"] == service_name:

            return service["port"]

    return None

def describe_vulnerabilities(data, cvss_metrics):

    descriptions = []

    for host in data["network"]["hosts"]:

        for vulnerability in host.get("vulnerabilities", []):

            cve_id = vulnerability["cve"]

            service_name = vulnerability["service"]

            metrics = cvss_metrics.get(cve_id)

            if metrics is None:
                raise ValueError(f"Missing CVSS data: {cve_id}")

            access, required = precondition(metrics)

            granted = postcondition(metrics)

            port = get_service_port(host, service_name)

            descriptions.append({
                "host": host["id"],
                "cve": cve_id,
                "service": service_name,
                "port": port,
                "access": access,
                "required_privilege": required,
                "granted_privilege": granted
            })

    return descriptions


def add_vulnerability_edges(graph, data, cvss_metrics):

    descriptions = describe_vulnerabilities(
        data,
        cvss_metrics
    )

    for vuln in descriptions:

        target_host = vuln["host"]

        required = vuln["required_privilege"]

        granted = vuln["granted_privilege"]

        access = vuln["access"]

        port = vuln["port"]

        cve = vuln["cve"]

        if granted == "NONE":
            continue

        target_node = (target_host, granted)

        for source_node in list(graph.nodes):

            source_host, source_privilege = source_node

            valid = False

            if access == "LOCAL_HOST_ACCESS":

                valid = (
                    source_host == target_host
                    and source_privilege != "NONE"
                    and has_required_privilege(
                        source_privilege,
                        required
                    )
                    and PRIVILEGE_LEVELS[granted]
                    > PRIVILEGE_LEVELS[source_privilege]
                )

            elif access == "REMOTE":

                valid = (
                    source_host != target_host
                    and required == "NONE"
                    and port is not None
                    and is_reachable(
                        data,
                        source_host,
                        target_host,
                        port
                    )
                )

            if valid:

                graph.add_edge(
                    source_node,
                    target_node,
                    edge_type="vulnerability",
                    cve=cve,
                    service=vuln["service"],
                    port=port,
                    access=access,
                    required_privilege=required,
                    granted_privilege=granted,
                    metrics=cvss_metrics[cve].copy()
                )

def add_misconfiguration_edges(graph, data):

    hosts = get_hosts(data)

    for host_id, host in hosts.items():

        for misconfig in host.get("misconfigurations", []):

            misconfig_id = misconfig["id"]

            service_name = misconfig["service"]

            granted = misconfig["grants"].upper()

            port = get_service_port(host, service_name)

            if port is None or port == 0:
                continue

            if granted not in ("USER", "ROOT"):
                raise ValueError(
                    f"Invalid privilege: {granted}"
                )

            target_node = (host_id, granted)

            for source_node in list(graph.nodes):

                source_host, source_privilege = source_node

                if source_host == host_id:
                    continue

                if is_reachable(
                    data,
                    source_host,
                    host_id,
                    port
                ):

                    graph.add_edge(
                        source_node,
                        target_node,
                        edge_type="misconfiguration",
                        misconfig_id=misconfig_id,
                        description=misconfig["description"],
                        service=service_name,
                        port=port,
                        access="REMOTE",
                        granted_privilege=granted,
                        conditional=True
                    )


def get_trust_required_privilege(trust):

    requirement = trust.get(
        "requires",
        "user on source"
    )

    privilege = requirement.split()[0].upper()

    if privilege not in ("USER", "ROOT"):
        raise ValueError(
            f"Invalid trust requirement: {requirement}"
        )

    return privilege

def get_trust_reachable_ports(data, trust):

    hosts = get_hosts(data)

    source = trust["from_host"]

    destination = trust["to_host"]

    services = hosts[destination]["services"]

    trust_type = trust["type"]

    if trust_type == "ssh-key":

        services = [
            service for service in services
            if service["name"] == "ssh"
        ]

    elif trust_type == "db-credentials-in-config":

        services = [
            service for service in services
            if service["name"] in ("mysql", "postgres")
        ]

    ports = {
        service["port"]
        for service in services
        if service["port"] != 0
    }

    return sorted(
        port for port in ports
        if is_reachable(
            data,
            source,
            destination,
            port
        )
    )

def add_trust_edges(graph, data):

    skipped_trusts = []

    for trust in data["network"]["trust_relations"]:

        trust_id = trust["id"]

        source = trust["from_host"]

        destination = trust["to_host"]

        required = get_trust_required_privilege(trust)

        granted = trust["grants"].upper()

        reachable_ports = get_trust_reachable_ports(
            data,
            trust
        )

        if not reachable_ports:

            skipped_trusts.append(trust_id)

            continue

        target_node = (destination, granted)

        for privilege in ("USER", "ROOT"):

            if has_required_privilege(
                privilege,
                required
            ):

                source_node = (source, privilege)

                graph.add_edge(
                    source_node,
                    target_node,
                    edge_type="trust",
                    trust_id=trust_id,
                    trust_type=trust["type"],
                    required_privilege=required,
                    granted_privilege=granted,
                    reachable_ports=reachable_ports
                )

    graph.graph["skipped_trusts"] = skipped_trusts


def build_attack_graph(data, cvss_metrics):

    graph = nx.MultiDiGraph()

    hosts = get_hosts(data)

    for host_id, host in hosts.items():

        for privilege in ("USER", "ROOT"):

            graph.add_node(
                (host_id, privilege),
                host=host_id,
                privilege=privilege,
                zone=host["zone"],
                criticality=host["criticality"]
            )

    graph.add_node(
        ("internet", "NONE"),
        host="internet",
        privilege="NONE",
        zone="internet",
        criticality=0
    )

    add_vulnerability_edges(
    graph,
    data,
    cvss_metrics
    )

    add_misconfiguration_edges(
        graph,
        data
    )

    add_trust_edges(graph, data)
    
    return graph

def reconcile_service_inventory(data):

    reconciled_data = deepcopy(data)

    hosts = get_hosts(reconciled_data)

    inferred_services = []

    for flow in reconciled_data["network"]["data_flows"]:

        if flow["protocol"].upper() != "SSH":
            continue

        destination = flow["dst"]

        if destination not in hosts:
            continue

        host = hosts[destination]

        service_exists = any(
            service["port"] == 22
            for service in host["services"]
        )

        if not service_exists:

            host["services"].append({
                "name": "ssh",
                "product": "unknown",
                "version": "unknown",
                "port": 22,
                "inferred": True
            })

            inferred_services.append({
                "host": destination,
                "service": "ssh",
                "evidence": flow["id"]
            })

    return reconciled_data, inferred_services
