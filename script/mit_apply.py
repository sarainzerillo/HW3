from copy import deepcopy

from graph import get_hosts

def apply_patch(data, mitigation):

    hosts = get_hosts(data)

    removed = 0

    for host_id, cve_id in mitigation["targets"]:

        if host_id not in hosts:

            raise ValueError(
                f"Unknown host: {host_id}"
            )

        host = hosts[host_id]

        vulnerabilities = host.get(
            "vulnerabilities", []
        )

        remaining = [
            vulnerability
            for vulnerability in vulnerabilities
            if vulnerability["cve"] != cve_id
        ]

        removed += (
            len(vulnerabilities) - len(remaining)
        )

        host["vulnerabilities"] = remaining

    return removed

def apply_fix_misconfig(data, mitigation):

    targets = set(mitigation["targets"])

    removed = 0

    for host in data["network"]["hosts"]:

        if "misconfigurations" not in host:
            continue

        misconfigurations = host["misconfigurations"]

        remaining = [
            misconfig
            for misconfig in misconfigurations
            if misconfig["id"] not in targets
        ]

        removed += (
            len(misconfigurations) - len(remaining)
        )

        host["misconfigurations"] = remaining

    return removed

def apply_mitigations(data, mitigations, selected_ids):

    modified_data = deepcopy(data)

    changes = {}

    for mitigation_id in dict.fromkeys(selected_ids):

        if mitigation_id not in mitigations:

            raise ValueError(
                f"Unknown mitigation: {mitigation_id}"
            )

        mitigation = mitigations[mitigation_id]

        mitigation_type = mitigation["type"]

        if mitigation_type == "patch":

            change = {
                "removed": apply_patch(
                    modified_data,
                    mitigation
                )
            }

        elif mitigation_type == "fix_misconfig":

            change = {
                "removed": apply_fix_misconfig(
                    modified_data,
                    mitigation
                )
            }

        elif mitigation_type == "remove_trust":

            change = {
                "removed": apply_remove_trust(
                    modified_data,
                    mitigation
                )
            }

        elif mitigation_type == "block_flow":

            change = {
                "rules_added": apply_block_flow(
                    modified_data,
                    mitigation
                )
            }

        elif mitigation_type == "scale_time":

            change = {
                "time_factor": apply_scale_time(
                    modified_data,
                    mitigation
                )
            }

        elif mitigation_type == "detect_only":

            change = {
                "detection_enabled": apply_detect_only(
                    modified_data,
                    mitigation
                )
            }

        else:

            raise NotImplementedError(
                f"Mitigation type not implemented: "
                f"{mitigation_type}"
            )

        changes[mitigation_id] = {
            "type": mitigation_type,
            **change
        }

    return modified_data, changes



def apply_remove_trust(data, mitigation):

    targets = set(mitigation["trusts"])

    trust_relations = data["network"]["trust_relations"]

    remaining = [
        trust
        for trust in trust_relations
        if trust["id"] not in targets
    ]

    removed = len(trust_relations) - len(remaining)

    data["network"]["trust_relations"] = remaining

    return removed


def resolve_endpoint(data, endpoint):

    hosts = get_hosts(data)

    zones = {
        zone["id"]
        for zone in data["network"]["zones"]
    }

    if endpoint in hosts:

        return hosts[endpoint]["zone"], endpoint

    if endpoint in zones:

        return endpoint, "*"

    raise ValueError(
        f"Unknown flow endpoint: {endpoint}"
    )


def apply_block_flow(data, mitigation):

    firewall_rules = data["network"]["firewall_rules"]

    added = 0

    for source, destination, port in mitigation["flows"]:

        src_zone, src_host = resolve_endpoint(
            data,
            source
        )

        dst_zone, dst_host = resolve_endpoint(
            data,
            destination
        )

        if type(port) is not int or not 1 <= port <= 65535:

            raise ValueError(
                f"Invalid port: {port}"
            )

        rule = {
            "src_zone": src_zone,
            "src_host": src_host,
            "dst_zone": dst_zone,
            "dst_host": dst_host,
            "ports": [port],
            "action": "deny"
        }

        if rule not in firewall_rules:

            firewall_rules.append(rule)

            added += 1

    return added

def apply_scale_time(data, mitigation):

    factor = mitigation["factor"]

    scope = mitigation["scope"]

    if factor < 1:
        raise ValueError(
            f"Invalid time scaling factor: {factor}"
        )

    if scope != "all-hosts":
        raise ValueError(
            f"Unsupported scaling scope: {scope}"
        )

    current_factor = data.get(
        "attack_time_factor", 1.0
    )

    data["attack_time_factor"] = (
        current_factor * factor
    )

    return data["attack_time_factor"]

def apply_detect_only(data, mitigation):

    detection_measures = data.setdefault(
        "detection_measures", []
    )

    mitigation_id = mitigation["id"]

    if mitigation_id not in detection_measures:

        detection_measures.append(
            mitigation_id
        )

    return True










