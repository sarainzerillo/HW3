
import json
import csv


def load_network(filepath):

    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)


# STRIDE categories applicable to each DFD element
STRIDE_RULES = {

    "external_entity": {
        "S": ("Spoofing", "Authentication"),
        "R": ("Repudiation", "Non-repudiation")
    },

    "process": {
        "S": ("Spoofing", "Authentication"),
        "T": ("Tampering", "Integrity"),
        "R": ("Repudiation", "Non-repudiation"),
        "I": ("Information Disclosure", "Confidentiality"),
        "D": ("Denial of Service", "Availability"),
        "E": ("Elevation of Privilege", "Authorization")
    },

    "data_store": {
        "T": ("Tampering", "Integrity"),
        "I": ("Information Disclosure", "Confidentiality"),
        "D": ("Denial of Service", "Availability")
    },

    "data_flow": {
        "T": ("Tampering", "Integrity"),
        "I": ("Information Disclosure", "Confidentiality"),
        "D": ("Denial of Service", "Availability")
    }
}


def get_external_entities(flows):

    entities = set()

    for flow in flows:

        for endpoint in [flow["src"], flow["dst"]]:

            if endpoint.startswith("ext-"):
                entities.add(endpoint)

    return sorted(entities)


def get_boundary_information(host_zones, flows):

    boundary_hosts = set()
    flow_boundaries = {}

    for flow in flows:

        src = flow["src"]
        dst = flow["dst"]

        src_is_external = src.startswith("ext-")
        dst_is_external = dst.startswith("ext-")

        # External entity communicating with an internal host
        if src_is_external or dst_is_external:

            if src in host_zones:
                boundary_hosts.add(src)

            if dst in host_zones:
                boundary_hosts.add(dst)

            flow_boundaries[flow["id"]] = True
            continue

        # Communication between different internal zones
        crosses_boundary = (
            host_zones[src] != host_zones[dst]
        )

        flow_boundaries[flow["id"]] = crosses_boundary

        if crosses_boundary:
            boundary_hosts.add(src)
            boundary_hosts.add(dst)

    return boundary_hosts, flow_boundaries


def build_description(element_type, category_code, context):

    name = context["name"]

    if element_type == "external_entity":

        descriptions = {
            "S": (
                f"An attacker could impersonate the external entity "
                f"{name} to interact with the network."
            ),
            "R": (
                f"Actions performed by {name} may not be reliably "
                f"recorded or attributable to that entity."
            )
        }

    elif element_type == "process":

        role = context["role"]
        assets = context["assets"]

        asset_text = (
            ", ".join(assets)
            if assets else "the data handled by this host"
        )

        descriptions = {
            "S": (
                f"An attacker could impersonate a legitimate user "
                f"or system interacting with {name} ({role})."
            ),
            "T": (
                f"An attacker could modify the configuration, "
                f"inputs, or data processed by {name}."
            ),
            "R": (
                f"Actions performed through {name} may not be "
                f"reliably logged or attributable to a user."
            ),
            "I": (
                f"Unauthorized access to {name} could expose "
                f"sensitive data, including: {asset_text}."
            ),
            "D": (
                f"An attacker could disrupt {name}, preventing "
                f"legitimate users or systems from accessing it."
            ),
            "E": (
                f"An attacker could exploit {name} to obtain "
                f"privileges beyond those intended for its users."
            )
        }

    elif element_type == "data_store":

        descriptions = {
            "T": (
                f"An attacker could modify the stored asset "
                f"{name} without authorization."
            ),
            "I": (
                f"Unauthorized access could expose the stored "
                f"asset {name}."
            ),
            "D": (
                f"An attacker could delete, corrupt, or make "
                f"the stored asset {name} unavailable."
            )
        }

    elif element_type == "data_flow":

        protocol = context["protocol"]
        data = context["data"]

        descriptions = {
            "T": (
                f"An attacker could intercept and modify "
                f"{data} transmitted through {protocol}."
            ),
            "I": (
                f"An attacker could intercept and disclose "
                f"{data} transmitted through {protocol}."
            ),
            "D": (
                f"An attacker could disrupt the transmission "
                f"of {data} through {protocol}."
            )
        }

    return descriptions[category_code]


def generate_threats(data):

    network = data["network"]

    hosts = network["hosts"]
    flows = network["data_flows"]

    threats = []
    threat_counter = 1

    # Build host-to-zone mapping once
    host_zones = {
        host["id"]: host["zone"]
        for host in hosts
    }

    boundary_hosts, flow_boundaries = (
        get_boundary_information(host_zones, flows)
    )

    def add_element_threats(
        element,
        element_type,
        context,
        crosses_boundary
    ):

        nonlocal threat_counter

        rules = STRIDE_RULES[element_type]

        for category_code, rule in rules.items():

            category, property_name = rule

            description = build_description(
                element_type,
                category_code,
                context
            )

            threats.append({

                "id": f"T{threat_counter:03d}",
                "element": element,
                "STRIDE category": category,
                "violated property": property_name,
                "description": description,
                "trust-boundary": (
                    "Yes" if crosses_boundary else "No"
                )

            })

            threat_counter += 1

    # 1. External entities
    external_entities = get_external_entities(flows)

    for entity in external_entities:

        context = {
            "name": entity
        }

        add_element_threats(
            entity,
            "external_entity",
            context,
            True
        )

    # 2. Processes (hosts)
    for host in hosts:

        host_id = host["id"]
        host_name = host["name"]

        element = f"{host_id} - {host_name}"

        context = {
            "name": host_name,
            "role": host["role"],
            "assets": host.get("data_assets", [])
        }

        add_element_threats(
            element,
            "process",
            context,
            host_id in boundary_hosts
        )

    # 3. Data stores
    for host in hosts:

        host_id = host["id"]

        for asset in host.get("data_assets", []):

            element = f"{host_id}::{asset}"

            context = {
                "name": asset
            }

            add_element_threats(
                element,
                "data_store",
                context,
                host_id in boundary_hosts
            )

    # 4. Data flows
    for flow in flows:

        src = flow["src"]
        dst = flow["dst"]

        element = f'{flow["id"]}: {src} -> {dst}'

        context = {
            "name": flow["id"],
            "protocol": flow["protocol"],
            "data": flow["data"]
        }

        add_element_threats(
            element,
            "data_flow",
            context,
            flow_boundaries[flow["id"]]
        )

    return threats


def export_threats(threats, filename):

    fieldnames = [
        "id",
        "element",
        "STRIDE category",
        "violated property",
        "description",
        "trust-boundary"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(threats)


def main():

    data = load_network("./network.json")

    threats = generate_threats(data)

    export_threats(
        threats,
        "stride_threats.csv"
    )

    print(f"Generated {len(threats)} threats.")
    print("Threat table exported to stride_threats.csv")


if __name__ == "__main__":
    main()
