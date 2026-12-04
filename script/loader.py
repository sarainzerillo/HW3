import json
import os


def load_network(filepath):

    if not os.path.exists(filepath):
        raise FileNotFoundError(
            f"Network file not found: {filepath}"
        )

    try:
        with open(filepath, "r", encoding="utf-8") as file:
            data = json.load(file)

    except json.JSONDecodeError as e:
        raise ValueError(
            f"Invalid JSON: {e}"
        )

    return data


def validate_structure(data):

    required_sections = {
        "metadata": dict,
        "network": dict,
        "attacker_scenarios": list,
        "goals": list,
        "mitigations": list,
        "total_mitigation_cost": int
    }

    # Check root structure
    for section, expected_type in required_sections.items():

        if section not in data:
            raise ValueError(
                f"Missing required section: {section}"
            )

        if not isinstance(data[section], expected_type):
            raise TypeError(
                f"Invalid type for '{section}': "
                f"expected {expected_type.__name__}"
            )

    # Check network structure
    required_network_sections = [
        "zones",
        "hosts",
        "firewall_rules",
        "trust_relations",
        "data_flows"
    ]

    network = data["network"]

    for section in required_network_sections:

        if section not in network:
            raise ValueError(
                f"Missing network section: {section}"
            )

        if not isinstance(network[section], list):
            raise TypeError(
                f"Invalid type for network.{section}: "
                "expected list"
            )

    return True


def validate_hosts(data):

    hosts = data["network"]["hosts"]
    zones = {z["id"] for z in data["network"]["zones"]}

    host_ids = set()

    required_fields = {
        "id": str,
        "name": str,
        "zone": str,
        "os": str,
        "role": str,
        "criticality": int,
        "services": list,
        "vulnerabilities": list,
        "accounts": list,
        "data_assets": list
    }

    for host in hosts:

        host_id = host.get("id", "<unknown>")

        # Check required fields and types
        for field, expected_type in required_fields.items():

            if field not in host:
                raise ValueError(
                    f"Host {host_id}: missing field '{field}'"
                )

            if type(host[field]) != expected_type:
                raise TypeError(
                    f"Host {host_id}: invalid type for '{field}'"
                )

        # Check unique host ID
        if host["id"] in host_ids:
            raise ValueError(
                f"Duplicate host ID: {host['id']}"
            )

        host_ids.add(host["id"])

        # Check zone reference
        if host["zone"] not in zones:
            raise ValueError(
                f"Host {host_id}: unknown zone '{host['zone']}'"
            )

        # Check criticality
        if not 1 <= host["criticality"] <= 5:
            raise ValueError(
                f"Host {host_id}: criticality must be between 1 and 5"
            )

    return True

def validate_host_details(data):

    hosts = data["network"]["hosts"]

    for host in hosts:

        host_id = host["id"]

        # Validate services
        service_names = set()

        for service in host["services"]:

            required = {
                "name": str,
                "product": str,
                "version": str,
                "port": int
            }

            for field, expected_type in required.items():

                if field not in service:
                    raise ValueError(
                        f"Host {host_id}: service missing '{field}'"
                    )

                if type(service[field]) != expected_type:
                    raise TypeError(
                        f"Host {host_id}: invalid service field '{field}'"
                    )

            if not 0 <= service["port"] <= 65535:
                raise ValueError(
                    f"Host {host_id}: invalid port {service['port']}"
                )

            service_names.add(service["name"])

        # Validate vulnerabilities
        for vulnerability in host["vulnerabilities"]:

            required = {
                "cve": str,
                "service": str
            }

            for field, expected_type in required.items():

                if field not in vulnerability:
                    raise ValueError(
                        f"Host {host_id}: vulnerability missing '{field}'"
                    )

                if type(vulnerability[field]) != expected_type:
                    raise TypeError(
                        f"Host {host_id}: invalid vulnerability field '{field}'"
                    )

            if vulnerability["service"] not in service_names:
                raise ValueError(
                    f"Host {host_id}: CVE {vulnerability['cve']} "
                    f"references unknown service '{vulnerability['service']}'"
                )

        # Validate accounts
        for account in host["accounts"]:

            required = {
                "user": str,
                "privilege": str
            }

            for field, expected_type in required.items():

                if field not in account:
                    raise ValueError(
                        f"Host {host_id}: account missing '{field}'"
                    )

                if type(account[field]) != expected_type:
                    raise TypeError(
                        f"Host {host_id}: invalid account field '{field}'"
                    )

        # Validate data assets
        for asset in host["data_assets"]:

            if type(asset) != str or not asset.strip():
                raise ValueError(
                    f"Host {host_id}: invalid data asset"
                )

    return True

def validate_zones(data):

    zones = data["network"]["zones"]
    zone_ids = set()

    for zone in zones:

        # Check required fields
        if "id" not in zone:
            raise ValueError("Zone missing 'id'")

        if "trusted" not in zone:
            raise ValueError(
                f"Zone {zone['id']}: missing 'trusted'"
            )

        # Check types
        if not isinstance(zone["id"], str) or not zone["id"].strip():
            raise ValueError("Invalid zone ID")

        if type(zone["trusted"]) != bool:
            raise TypeError(
                f"Zone {zone['id']}: 'trusted' must be boolean"
            )

        # Check unique IDs
        if zone["id"] in zone_ids:
            raise ValueError(
                f"Duplicate zone ID: {zone['id']}"
            )

        zone_ids.add(zone["id"])

    return True


def validate_firewall_rules(data):

    rules = data["network"]["firewall_rules"]

    hosts = {
        host["id"]: host["zone"]
        for host in data["network"]["hosts"]
    }

    zones = {
        zone["id"]
        for zone in data["network"]["zones"]
    }

    for i, rule in enumerate(rules):

        rule_id = f"Firewall rule {i + 1}"

        required_fields = {
            "src_zone": str,
            "src_host": str,
            "dst_zone": str,
            "dst_host": str,
            "ports": list,
            "action": str
        }

        # Check required fields and types
        for field, expected_type in required_fields.items():

            if field not in rule:
                raise ValueError(
                    f"{rule_id}: missing field '{field}'"
                )

            if type(rule[field]) != expected_type:
                raise TypeError(
                    f"{rule_id}: invalid type for '{field}'"
                )

        # Check zones
        for field in ["src_zone", "dst_zone"]:

            if rule[field] not in zones:
                raise ValueError(
                    f"{rule_id}: unknown zone '{rule[field]}'"
                )

        # Check source and destination hosts
        for field, zone_field in [
            ("src_host", "src_zone"),
            ("dst_host", "dst_zone")
        ]:

            host_id = rule[field]

            if host_id != "*":

                if host_id not in hosts:
                    raise ValueError(
                        f"{rule_id}: unknown host '{host_id}'"
                    )

                if hosts[host_id] != rule[zone_field]:
                    raise ValueError(
                        f"{rule_id}: host '{host_id}' "
                        f"does not belong to zone '{rule[zone_field]}'"
                    )

        # Check ports
        if not rule["ports"]:
            raise ValueError(
                f"{rule_id}: ports cannot be empty"
            )

        for port in rule["ports"]:

            if type(port) != int or not 0 <= port <= 65535:
                raise ValueError(
                    f"{rule_id}: invalid port '{port}'"
                )

        # Check action
        if rule["action"] not in ["allow", "deny"]:
            raise ValueError(
                f"{rule_id}: invalid action '{rule['action']}'"
            )

    return True


def validate_trust_relations(data):

    relations = data["network"]["trust_relations"]

    host_ids = {
        host["id"]
        for host in data["network"]["hosts"]
    }

    relation_ids = set()

    for relation in relations:

        relation_id = relation.get("id", "<unknown>")

        required_fields = {
            "id": str,
            "from_host": str,
            "to_host": str,
            "type": str,
            "grants": str
        }

        # Check required fields and types
        for field, expected_type in required_fields.items():

            if field not in relation:
                raise ValueError(
                    f"Trust relation {relation_id}: "
                    f"missing field '{field}'"
                )

            if type(relation[field]) != expected_type:
                raise TypeError(
                    f"Trust relation {relation_id}: "
                    f"invalid type for '{field}'"
                )

            if not relation[field].strip():
                raise ValueError(
                    f"Trust relation {relation_id}: "
                    f"empty field '{field}'"
                )

        # Check unique IDs
        if relation["id"] in relation_ids:
            raise ValueError(
                f"Duplicate trust relation ID: {relation['id']}"
            )

        relation_ids.add(relation["id"])

        # Check source and destination hosts
        for field in ["from_host", "to_host"]:

            if relation[field] not in host_ids:
                raise ValueError(
                    f"Trust relation {relation_id}: "
                    f"unknown host '{relation[field]}'"
                )

        # Check granted privilege
        if relation["grants"] not in ["user", "root"]:
            raise ValueError(
                f"Trust relation {relation_id}: "
                f"invalid privilege '{relation['grants']}'"
            )

        # Check optional requirements
        if "requires" in relation:

            if type(relation["requires"]) != str:
                raise TypeError(
                    f"Trust relation {relation_id}: "
                    "'requires' must be a string"
                )

            if relation["requires"] not in [
                "user on source",
                "root on source"
            ]:
                raise ValueError(
                    f"Trust relation {relation_id}: "
                    f"invalid requirement '{relation['requires']}'"
                )

    return True


def validate_data_flows(data):

    flows = data["network"]["data_flows"]

    host_ids = {
        host["id"]
        for host in data["network"]["hosts"]
    }

    flow_ids = set()

    for flow in flows:

        flow_id = flow.get("id", "<unknown>")

        required_fields = {
            "id": str,
            "src": str,
            "dst": str,
            "protocol": str,
            "data": str
        }

        # Check required fields and types
        for field, expected_type in required_fields.items():

            if field not in flow:
                raise ValueError(
                    f"Data flow {flow_id}: missing field '{field}'"
                )

            if type(flow[field]) != expected_type:
                raise TypeError(
                    f"Data flow {flow_id}: invalid type for '{field}'"
                )

            if not flow[field].strip():
                raise ValueError(
                    f"Data flow {flow_id}: empty field '{field}'"
                )

        # Check unique IDs
        if flow["id"] in flow_ids:
            raise ValueError(
                f"Duplicate data flow ID: {flow['id']}"
            )

        flow_ids.add(flow["id"])

        # Check endpoints
        for endpoint in ["src", "dst"]:

            value = flow[endpoint]

            if value not in host_ids and not value.startswith("ext-"):
                raise ValueError(
                    f"Data flow {flow_id}: "
                    f"unknown endpoint '{value}'"
                )

    return True

def validate_attacker_scenarios(data):

    scenarios = data["attacker_scenarios"]

    hosts = {
        host["id"]
        for host in data["network"]["hosts"]
    }

    zones = {
        zone["id"]
        for zone in data["network"]["zones"]
    }

    scenario_ids = set()

    for scenario in scenarios:

        scenario_id = scenario.get("id", "<unknown>")

        required_fields = {
            "id": str,
            "name": str,
            "initial_privilege": str
        }

        for field, expected_type in required_fields.items():

            if field not in scenario:
                raise ValueError(
                    f"Scenario {scenario_id}: missing '{field}'"
                )

            if type(scenario[field]) != expected_type:
                raise TypeError(
                    f"Scenario {scenario_id}: invalid type for '{field}'"
                )

        if scenario["id"] in scenario_ids:
            raise ValueError(
                f"Duplicate scenario ID: {scenario['id']}"
            )

        scenario_ids.add(scenario["id"])

        # Exactly one entry point must be specified
        has_host = "entry_host" in scenario
        has_zone = "entry_zone" in scenario

        if has_host == has_zone:
            raise ValueError(
                f"Scenario {scenario_id}: specify exactly one "
                "of entry_host or entry_zone"
            )

        if has_host and scenario["entry_host"] not in hosts:
            raise ValueError(
                f"Scenario {scenario_id}: unknown entry host "
                f"'{scenario['entry_host']}'"
            )

        if has_zone and scenario["entry_zone"] not in zones:
            raise ValueError(
                f"Scenario {scenario_id}: unknown entry zone "
                f"'{scenario['entry_zone']}'"
            )

        if scenario["initial_privilege"] not in ["none", "user", "root"]:
            raise ValueError(
                f"Scenario {scenario_id}: invalid initial privilege"
            )

    return True


def validate_goals(data):

    goals = data["goals"]

    hosts = {
        host["id"]
        for host in data["network"]["hosts"]
    }

    goal_ids = set()

    for goal in goals:

        goal_id = goal.get("id", "<unknown>")

        required_fields = {
            "id": str,
            "host": str,
            "privilege": str,
            "property": str,
            "description": str
        }

        for field, expected_type in required_fields.items():

            if field not in goal:
                raise ValueError(
                    f"Goal {goal_id}: missing '{field}'"
                )

            if type(goal[field]) != expected_type:
                raise TypeError(
                    f"Goal {goal_id}: invalid type for '{field}'"
                )

        if goal["id"] in goal_ids:
            raise ValueError(
                f"Duplicate goal ID: {goal['id']}"
            )

        goal_ids.add(goal["id"])

        if goal["host"] not in hosts:
            raise ValueError(
                f"Goal {goal_id}: unknown host '{goal['host']}'"
            )

        if goal["privilege"] not in ["user", "root"]:
            raise ValueError(
                f"Goal {goal_id}: invalid privilege"
            )

        if goal["property"] not in [
            "confidentiality",
            "integrity",
            "availability"
        ]:
            raise ValueError(
                f"Goal {goal_id}: invalid security property"
            )

    return True


def validate_mitigations(data):

    mitigations = data["mitigations"]

    hosts = {
        host["id"]: host
        for host in data["network"]["hosts"]
    }

    zones = {
        zone["id"]
        for zone in data["network"]["zones"]
    }

    trusts = {
        relation["id"]
        for relation in data["network"]["trust_relations"]
    }

    mitigation_ids = set()
    total_cost = 0

    valid_types = {
        "patch",
        "block_flow",
        "remove_trust",
        "scale_time",
        "fix_misconfig",
        "detect_only"
    }

    for mitigation in mitigations:

        mitigation_id = mitigation.get("id", "<unknown>")

        # Common fields
        required_fields = {
            "id": str,
            "name": str,
            "cost": int,
            "type": str
        }

        for field, expected_type in required_fields.items():

            if field not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing '{field}'"
                )

            if type(mitigation[field]) != expected_type:
                raise TypeError(
                    f"Mitigation {mitigation_id}: invalid type for '{field}'"
                )

        # Check ID
        if not mitigation["id"].strip():
            raise ValueError("Empty mitigation ID")

        if mitigation["id"] in mitigation_ids:
            raise ValueError(
                f"Duplicate mitigation ID: {mitigation['id']}"
            )

        mitigation_ids.add(mitigation["id"])

        # Check name and cost
        if not mitigation["name"].strip():
            raise ValueError(
                f"Mitigation {mitigation_id}: empty name"
            )

        if mitigation["cost"] < 0:
            raise ValueError(
                f"Mitigation {mitigation_id}: negative cost"
            )

        total_cost += mitigation["cost"]

        # Check mitigation type
        m_type = mitigation["type"]

        if m_type not in valid_types:
            raise ValueError(
                f"Mitigation {mitigation_id}: "
                f"unknown type '{m_type}'"
            )

        # Type-specific validation

        if m_type == "patch":

            if "targets" not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing targets"
                )

            if not isinstance(mitigation["targets"], list):
                raise TypeError(
                    f"Mitigation {mitigation_id}: targets must be a list"
                )

            for target in mitigation["targets"]:

                if not isinstance(target, list) or len(target) != 2:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        "invalid patch target"
                    )

                host_id, cve = target

                if host_id not in hosts:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"unknown host '{host_id}'"
                    )

                host_cves = {
                    v["cve"]
                    for v in hosts[host_id]["vulnerabilities"]
                }

                if cve not in host_cves:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"{cve} not found on {host_id}"
                    )

        elif m_type == "block_flow":

            if "flows" not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing flows"
                )

            if not isinstance(mitigation["flows"], list):
                raise TypeError(
                    f"Mitigation {mitigation_id}: flows must be a list"
                )

            for flow in mitigation["flows"]:

                if not isinstance(flow, list) or len(flow) != 3:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: invalid flow"
                    )

                src, dst, port = flow

                if src not in hosts and src not in zones:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"unknown source '{src}'"
                    )

                if dst not in hosts and dst not in zones:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"unknown destination '{dst}'"
                    )

                if type(port) != int or not 1 <= port <= 65535:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: invalid port"
                    )

        elif m_type == "remove_trust":

            if "trusts" not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing trusts"
                )

            if not isinstance(mitigation["trusts"], list):
                raise TypeError(
                    f"Mitigation {mitigation_id}: trusts must be a list"
                )

            for trust_id in mitigation["trusts"]:

                if trust_id not in trusts:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"unknown trust relation '{trust_id}'"
                    )

        elif m_type == "scale_time":

            if "factor" not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing factor"
                )

            if type(mitigation["factor"]) not in [int, float]:
                raise TypeError(
                    f"Mitigation {mitigation_id}: invalid factor"
                )

            if mitigation["factor"] <= 0:
                raise ValueError(
                    f"Mitigation {mitigation_id}: factor must be positive"
                )

            if "scope" not in mitigation or not isinstance(
                mitigation["scope"], str
            ):
                raise ValueError(
                    f"Mitigation {mitigation_id}: invalid scope"
                )

        elif m_type == "fix_misconfig":

            if "targets" not in mitigation:
                raise ValueError(
                    f"Mitigation {mitigation_id}: missing targets"
                )

            if not isinstance(mitigation["targets"], list):
                raise TypeError(
                    f"Mitigation {mitigation_id}: targets must be a list"
                )

            for target in mitigation["targets"]:

                if target not in ["MC1", "MC2"]:
                    raise ValueError(
                        f"Mitigation {mitigation_id}: "
                        f"unknown misconfiguration '{target}'"
                    )

        # detect_only requires no additional fields

    # Check total mitigation cost
    if total_cost != data["total_mitigation_cost"]:
        raise ValueError(
            f"Total mitigation cost mismatch: "
            f"calculated {total_cost}, "
            f"expected {data['total_mitigation_cost']}"
        )

    return True























if __name__ == "__main__":

    data = load_network("./network.json")

    validate_structure(data)
    validate_hosts(data)
    validate_host_details(data)
    validate_zones(data)
    validate_firewall_rules(data)
    validate_trust_relations(data)
    validate_data_flows(data)
    validate_attacker_scenarios(data)
    validate_goals(data)
    validate_mitigations(data)

    print("JSON successfully loaded")
    print("Network structure is valid")
    print("Hosts are valid")
    print("Host details are valid")
    print("Zones are valid")
    print("Firewall rules are valid")
    print("Trust relations are valid")
    print("Data flows are valid")
    print("Attacker scenarios are valid")
    print("Goals are valid")
    print("Mitigations are valid")
    print(f"Number of mitigations: {len(data['mitigations'])}")


