from loader import load_network
from pprint import pprint

data = load_network("./network.json")

pprint(data["network"]["firewall_rules"])


import json
import csv


def load_network(filepath):

    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)


def build_reachability_matrix(data):

    hosts = data["network"]["hosts"]
    rules = data["network"]["firewall_rules"]

    host_ids = [host["id"] for host in hosts]

    host_zones = {
        host["id"]: host["zone"]
        for host in hosts
    }

    zone_hosts = {}

    for host in hosts:
        zone_hosts.setdefault(host["zone"], []).append(host["id"])

    # Initialize matrix with zeros
    matrix = {
        src: {
            dst: 0
            for dst in host_ids
        }
        for src in host_ids
    }

    # Apply firewall rules
    for rule in rules:

        if rule["action"] != "allow":
            continue

        src_zone = rule["src_zone"]
        dst_zone = rule["dst_zone"]

        if rule["src_host"] == "*":
            sources = zone_hosts.get(src_zone, [])
        else:
            sources = [rule["src_host"]]

        if rule["dst_host"] == "*":
            destinations = zone_hosts.get(dst_zone, [])
        else:
            destinations = [rule["dst_host"]]

        for src in sources:

            for dst in destinations:

                if src not in host_zones:
                    continue

                if dst not in host_zones:
                    continue

                if host_zones[src] != src_zone:
                    continue

                if host_zones[dst] != dst_zone:
                    continue

                matrix[src][dst] = 1

    return host_ids, matrix


def print_matrix(host_ids, matrix):

    print("\nREACHABILITY MATRIX\n")

    print("Source/Dest".ljust(13), end="")

    for host in host_ids:
        print(host.rjust(5), end="")

    print()

    for src in host_ids:

        print(src.ljust(13), end="")

        for dst in host_ids:
            print(str(matrix[src][dst]).rjust(5), end="")

        print()


def export_matrix(host_ids, matrix, filename):

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow(["Source/Destination"] + host_ids)

        for src in host_ids:

            writer.writerow(
                [src] + [
                    matrix[src][dst]
                    for dst in host_ids
                ]
            )


def main():

    data = load_network("./network.json")

    host_ids, matrix = build_reachability_matrix(data)

    print_matrix(host_ids, matrix)

    export_matrix(
        host_ids,
        matrix,
        "reachability_matrix.csv"
    )

    print("\nReachability matrix successfully generated.")


if __name__ == "__main__":
    main()
