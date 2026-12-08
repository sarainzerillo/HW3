import math
import time
import networkx as nx

from collections import Counter
from pprint import pprint

from mapper import load_cves

from config import (
    NETWORK_FILE,
    CVSS_FILE
)

from sensitivity import (
    run_sensitivity_analysis,
    print_sensitivity_results
)

from data import (
    load_json,
    save_json,
    load_or_fetch_nvd,
    extract_cvss_metrics,
    apply_cvss_overrides
)

from priviledges import (
    precondition,
    postcondition,
    has_required_privilege
)

from graph import (
    get_hosts,
    is_reachable,
    describe_vulnerabilities,
    build_attack_graph,
    reconcile_service_inventory
)

from paths import (
    get_initial_node,
    get_goal_nodes,
    enumerate_paths,
    evaluate_scenarios
)

from risk import (
    calculate_attack_rate,
    calculate_mtao,
    calculate_likelihood,
    calculate_impact,
    get_edge_attack_rate,
    get_edge_impact,
    calculate_path_risk,
    calculate_target_risk,
    evaluate_risks,
    rank_all_paths
)

from export import (
    export_ranked_paths,
    export_target_risks,
    export_json_results,
    export_sensitivity_results
)

from visualization import (
    visualize_attack_graph,
    visualize_top_paths
)






def print_path_statistics(results):

    print("\nAttack path statistics:")

    for (scenario_id, goal_id), result in results.items():

        print(f"\nScenario: {scenario_id}")
        print(f"Goal: {goal_id}")

        print("Reachable:", result["reachable"])

        print("Number of paths:", result["path_count"])

        print("Cutoff:", result["cutoff"])

        print(
            f"Computation time: "
            f"{result['computation_time']:.6f} seconds"
        )

def inspect_graph_connectivity(graph, data):

    print("\nInspecting graph connectivity:")

    for scenario in data["attacker_scenarios"]:

        source = get_initial_node(scenario)

        reachable_nodes = nx.descendants(
            graph,
            source
        )

        print(f"\nScenario: {scenario['id']}")

        print(
            "Outgoing edges:",
            graph.out_degree(source)
        )

        print(
            "Reachable security states:",
            len(reachable_nodes)
        )

    print("\nGoal connectivity:")

    for goal in data["goals"]:

        print(f"\nGoal: {goal['id']}")

        for target in get_goal_nodes(goal):

            print(
                "Required privilege:",
                target[1]
            )

            print(
                "Incoming edges:",
                graph.in_degree(target)
            )

            print(
                "Number of predecessor states:",
                len(list(graph.predecessors(target)))
            )



def print_risk_statistics(risk_results):

    print("\nRisk assessment results:")

    for (scenario_id, goal_id), result in risk_results.items():

        print(f"\nScenario: {scenario_id}")

        print(f"Goal: {goal_id}")

        print("Reachable:", result["reachable"])

        print("Number of paths:", result["path_count"])

        print(
            f"Target risk: "
            f"{result['target_risk']:.6f}"
        )

        if result["paths"]:

            highest = result["paths"][0]

            print(
                f"MTAO: "
                f"{highest['mtao']:.6f}"
            )

            print(
                f"Likelihood: "
                f"{highest['likelihood']:.6f}"
            )

            print(
                f"Impact: "
                f"{highest['impact']:.6f}"
            )


def print_ranked_paths(ranked_paths, limit=3):

    print("\nGlobal path ranking:")

    print("Total ranked paths:", len(ranked_paths))

    for result in ranked_paths[:limit]:

        print(f"\nRank: {result['rank']}")

        print("Scenario:", result["scenario"])

        print("Goal:", result["goal"])

        print("Length:", result["length"])

        print(f"MTAO: {result['mtao']:.6f}")

        print(
            f"Likelihood: "
            f"{result['likelihood']:.6f}"
        )

        print(f"Impact: {result['impact']:.6f}")

        print(f"Risk: {result['risk']:.6f}")


def main():

    cves = load_cves()

    print(f"Unique CVEs in the network: {len(cves)}")

    nvd_data = load_or_fetch_nvd(cves)

    cvss_metrics = extract_cvss_metrics(nvd_data)

    for cve in cves:
        cvss_metrics.setdefault(cve, None)

    nvd_available = sum(
        cvss_metrics[cve] is not None
        for cve in cves
    )

    print(f"NVD CVSS 3.1 assessments: {nvd_available}")

    cvss_metrics = apply_cvss_overrides(cvss_metrics)

    available = sum(
        cvss_metrics[cve] is not None
        for cve in cves
    )

    print(f"Total available CVSS assessments: {available}")

    missing = [
        cve for cve in cves
        if cvss_metrics[cve] is None
    ]

    print(f"Missing CVSS assessments: {len(missing)}")

    for cve in missing:
        print(cve)

    save_json(cvss_metrics, CVSS_FILE)

    print(f"\nResults saved to: {CVSS_FILE}")

    
    network_data = load_json(NETWORK_FILE)

    graph = build_attack_graph(
    network_data,
    cvss_metrics
    )

    results = evaluate_scenarios(
        graph,
        network_data,
        cutoff=None
    )

    print_path_statistics(results)
    inspect_graph_connectivity(graph, network_data)

    reconciled_data, inferred_services = (
    reconcile_service_inventory(network_data)
    )

    print("\nInferred services:")

    pprint(inferred_services)

    print("\nReconciled graph:")

    

    reconciled_graph = build_attack_graph(
        reconciled_data,
        cvss_metrics
    )

    reconciled_results = evaluate_scenarios(
        reconciled_graph,
        reconciled_data,
        cutoff=None
    )

    print_path_statistics(reconciled_results)

    

    risk_results = evaluate_risks(
        reconciled_graph,
        reconciled_results
    )

    print_risk_statistics(risk_results)

    ranked_paths = rank_all_paths(risk_results)
    print_ranked_paths(ranked_paths, limit=3)

    export_ranked_paths(ranked_paths)

    export_target_risks(risk_results)

    export_json_results(
        reconciled_graph,
        risk_results,
        ranked_paths
    )

    visualize_attack_graph(
    reconciled_graph,
    ranked_paths
    )

    visualize_top_paths(
        reconciled_graph,
        ranked_paths
    )

    sensitivity_results = run_sensitivity_analysis(
    reconciled_graph,
    reconciled_results,
    risk_results
)

    print_sensitivity_results(
        sensitivity_results
    )

    export_sensitivity_results(
        sensitivity_results
    )





if __name__ == "__main__":
    main()