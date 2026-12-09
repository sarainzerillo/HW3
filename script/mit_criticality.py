from collections import Counter

from graph import get_hosts
from mit_risk import calculate_total_paths

def count_path_dependencies(graph, baseline):

    edge_counts = Counter()

    vulnerability_counts = Counter()

    for result in baseline["risk_results"].values():

        for path_result in result["paths"]:

            path = path_result["path"]

            path_edges = set(path)

            path_vulnerabilities = set()

            for source, target, key in path_edges:

                attributes = graph.edges[
                    source, target, key
                ]

                if attributes["edge_type"] == "vulnerability":

                    vulnerability_id = (
                        target[0],
                        attributes["cve"]
                    )

                    path_vulnerabilities.add(
                        vulnerability_id
                    )

            edge_counts.update(path_edges)

            vulnerability_counts.update(
                path_vulnerabilities
            )

    return edge_counts, vulnerability_counts

def analyze_edge_criticality(
    graph,
    edge_counts,
    total_paths
):

    results = []

    for source, target, key, attributes in graph.edges(
        keys=True,
        data=True
    ):

        edge = (source, target, key)

        affected_paths = edge_counts[edge]

        percentage = (
            affected_paths / total_paths * 100
            if total_paths else 0.0
        )

        results.append({
            "source": source,
            "target": target,
            "key": key,
            "type": attributes["edge_type"],
            "cve": attributes.get("cve"),
            "trust_id": attributes.get("trust_id"),
            "misconfig_id": attributes.get("misconfig_id"),
            "affected_paths": affected_paths,
            "remaining_paths": total_paths - affected_paths,
            "criticality_percentage": percentage
        })

    results.sort(
        key=lambda item: item["affected_paths"],
        reverse=True
    )

    return results

def analyze_vulnerability_criticality(
    data,
    cvss_metrics,
    vulnerability_counts,
    total_paths
):

    results = []

    hosts = get_hosts(data)

    for host_id, host in hosts.items():

        for vulnerability in host.get(
            "vulnerabilities", []
        ):

            cve_id = vulnerability["cve"]

            affected_paths = vulnerability_counts[
                (host_id, cve_id)
            ]

            percentage = (
                affected_paths / total_paths * 100
                if total_paths else 0.0
            )

            results.append({
                "host": host_id,
                "cve": cve_id,
                "cvss_score": cvss_metrics[
                    cve_id
                ]["base_score"],
                "affected_paths": affected_paths,
                "remaining_paths": total_paths - affected_paths,
                "criticality_percentage": percentage
            })

    results.sort(
        key=lambda item: (
            -item["affected_paths"],
            -item["cvss_score"],
            item["host"],
            item["cve"]
        )
    )

    return results

def analyze_criticality(
    graph,
    data,
    cvss_metrics,
    baseline
):

    total_paths = calculate_total_paths(baseline)

    edge_counts, vulnerability_counts = (
        count_path_dependencies(
            graph,
            baseline
        )
    )

    edges = analyze_edge_criticality(
        graph,
        edge_counts,
        total_paths
    )

    vulnerabilities = analyze_vulnerability_criticality(
        data,
        cvss_metrics,
        vulnerability_counts,
        total_paths
    )

    return {
        "total_paths": total_paths,
        "edges": edges,
        "vulnerabilities": vulnerabilities
    }


def print_criticality_results(results):

    print("\nCritical edge analysis:")

    for edge in results["edges"][:5]:

        print(
            f"{edge['source']} -> "
            f"{edge['target']} | "
            f"Key: {edge['key']} | "
            f"Type: {edge['type']} | "
            f"Affected paths: {edge['affected_paths']}"
        )

    print("\nVulnerability criticality:")

    for vulnerability in results["vulnerabilities"]:

        print(
            f"{vulnerability['host']} | "
            f"{vulnerability['cve']} | "
            f"CVSS: {vulnerability['cvss_score']} | "
            f"Affected paths: "
            f"{vulnerability['affected_paths']} | "
            f"Criticality: "
            f"{vulnerability['criticality_percentage']:.2f}%"
        )

    maximum_cvss = max(
        vulnerability["cvss_score"]
        for vulnerability in results["vulnerabilities"]
    )

    print("\nHighest-CVSS vulnerabilities:")

    for vulnerability in results["vulnerabilities"]:

        if vulnerability["cvss_score"] == maximum_cvss:

            print(vulnerability)

    print("\nMost critical vulnerabilities:")

    maximum_criticality = max(
        vulnerability["affected_paths"]
        for vulnerability in results["vulnerabilities"]
    )

    for vulnerability in results["vulnerabilities"]:

        if vulnerability["affected_paths"] == maximum_criticality:

            print(vulnerability)


