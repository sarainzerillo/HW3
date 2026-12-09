import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent.parent / "script"
sys.path.insert(0, str(SCRIPT_DIR))

import math
import time
import networkx as nx

from collections import Counter
from pprint import pprint
from copy import deepcopy
from mit_risk import evaluate_mitigation_subset
from mit_catalogue import load_mitigations
from mit_optimize import greedy_selection
from mit_criticality import analyze_criticality

from mit_apply import apply_mitigations
from mit_risk import (
    calculate_total_risk,
    calculate_total_paths,
    evaluate_individual_mitigations
)

from itertools import combinations

from mit_optimize import (
    prune_mitigations,
    brute_force_selection
)


from config import (
    NETWORK_FILE,
    CVSS_FILE,
    PRIVILEGE_LEVELS,
    CIA_LEVELS,
    NON_CVE_RATES,
    IMPACT_WEIGHTS,
    NON_CVE_IMPACT_PROFILES
)

from data import load_json

from priviledges import (
    precondition,
    postcondition,
    has_required_privilege
)

from graph import (
    get_hosts,
    is_reachable,
    get_service_port,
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

from sensitivity import (
    get_sensitivity_cases,
    run_sensitivity_analysis
)



def test_reachability():

    example = {
        "network": {
            "hosts": [
                {
                    "id": "A",
                    "zone": "zone1",
                    "services": []
                },
                {
                    "id": "B",
                    "zone": "zone2",
                    "services": [
                        {"port": 443},
                        {"port": 22}
                    ]
                }
            ],
            "firewall_rules": [
                {
                    "src_zone": "zone1",
                    "src_host": "A",
                    "dst_zone": "zone2",
                    "dst_host": "B",
                    "ports": [443],
                    "action": "allow"
                }
            ]
        }
    }

    print("\nTesting reachability:")

    print("Port 443:", is_reachable(example, "A", "B", 443))

    print("Port 22:", is_reachable(example, "A", "B", 22))

    print("Port 0:", is_reachable(example, "A", "B", 0))

def test_privilege_model():

    example = {
        "AV": "NETWORK",
        "PR": "HIGH",
        "S": "UNCHANGED",
        "C": "HIGH",
        "I": "HIGH",
        "A": "HIGH"
    }

    print("\nTesting privilege model:")

    print("Precondition:", precondition(example))
    print("Postcondition:", postcondition(example))


def test_attack_rate():

    example = {
        "AV": "NETWORK",
        "AC": "LOW",
        "PR": "NONE",
        "UI": "NONE",
        "S": "UNCHANGED"
    }

    attack_rate = calculate_attack_rate(example)

    print("\nTesting attack rate:")

    print(f"Lambda: {attack_rate:.8f}")

    assert abs(
        attack_rate - 0.47287625
    ) < 1e-8

    print("Attack rate validation passed.")

def test_mtao():

    attack_rates = [0.25, 0.50]

    mtao = calculate_mtao(attack_rates)

    print("\nTesting MTAO:")

    print(f"MTAO: {mtao:.6f}")

    assert abs(mtao - 6.0) < 1e-8

    print("MTAO validation passed.")

def test_impact():

    example = {
        "C": "HIGH",
        "I": "HIGH",
        "A": "HIGH"
    }

    impact = calculate_impact(example)

    print("\nTesting impact:")

    print(f"Impact: {impact:.6f}")

    assert abs(impact - 4.5) < 1e-8

    mixed_example = {
        "C": "HIGH",
        "I": "LOW",
        "A": "NONE"
    }

    assert abs(
        calculate_impact(mixed_example) - 1.625
    ) < 1e-8

    print("Impact validation passed.")


def test_likelihood():

    mtao = 6.0

    likelihood = calculate_likelihood(mtao)

    print("\nTesting likelihood:")

    print(f"MTAO: {mtao:.6f}")

    print(f"Likelihood: {likelihood:.6f}")

    assert abs(
        likelihood - 1.58362492
    ) < 1e-6

    assert (
        calculate_likelihood(6)
        > calculate_likelihood(12)
    )

    print("Likelihood validation passed.")


def test_edge_attack_rate():

    vulnerability = {
        "edge_type": "vulnerability",
        "metrics": {
            "AV": "NETWORK",
            "AC": "LOW",
            "PR": "NONE",
            "UI": "NONE",
            "S": "UNCHANGED"
        }
    }

    misconfiguration = {
        "edge_type": "misconfiguration"
    }

    trust = {
        "edge_type": "trust"
    }

    print("\nTesting edge attack rates:")

    for edge in (
        vulnerability,
        misconfiguration,
        trust
    ):

        rate = get_edge_attack_rate(edge)

        print(
            f"{edge['edge_type']}: "
            f"{rate:.8f}"
        )

        assert 0 < rate < 1

    assert abs(
        get_edge_attack_rate(vulnerability)
        - 0.47287625
    ) < 1e-8

    assert get_edge_attack_rate(
        misconfiguration
    ) == 0.25

    assert get_edge_attack_rate(
        trust
    ) == 0.40

    print("Edge attack rate validation passed.")

def test_edge_impact():

    vulnerability = {
        "edge_type": "vulnerability",
        "metrics": {
            "C": "HIGH",
            "I": "HIGH",
            "A": "HIGH"
        }
    }

    misconfiguration = {
        "edge_type": "misconfiguration",
        "granted_privilege": "USER"
    }

    trust = {
        "edge_type": "trust",
        "granted_privilege": "ROOT"
    }

    print("\nTesting edge impact:")

    for edge in (
        vulnerability,
        misconfiguration,
        trust
    ):

        impact = get_edge_impact(edge)

        print(
            f"{edge['edge_type']}: "
            f"{impact:.6f}"
        )

        assert 0 <= impact <= 4.5

    assert get_edge_impact(vulnerability) == 4.5

    assert get_edge_impact(misconfiguration) == 1.625

    assert get_edge_impact(trust) == 4.5

    print("Edge impact validation passed.")

def test_path_risk():

    graph = nx.MultiDiGraph()

    graph.add_edge(
        "A",
        "B",
        key="E1",
        edge_type="misconfiguration",
        granted_privilege="USER"
    )

    graph.add_edge(
        "B",
        "C",
        key="E2",
        edge_type="trust",
        granted_privilege="USER"
    )

    path = [
        ("A", "B", "E1"),
        ("B", "C", "E2")
    ]

    result = calculate_path_risk(graph, path)

    print("\nTesting path risk:")

    pprint(result)

    assert result["length"] == 2

    assert abs(result["mtao"] - 6.5) < 1e-8

    assert result["impact"] == 1.625

    assert result["risk"] > 0

    print("Path risk validation passed.")

def test_target_risk():

    path_results = [
        {"risk": 1.2},
        {"risk": 2.4},
        {"risk": 0.8}
    ]

    target_risk = calculate_target_risk(
        path_results
    )

    print("\nTesting target risk:")

    print(f"Target risk: {target_risk:.6f}")

    assert target_risk == 2.4

    assert calculate_target_risk([]) == 0.0

    print("Target risk validation passed.")


def test_vulnerability_descriptions(data, cvss_metrics):

    descriptions = describe_vulnerabilities(
        data,
        cvss_metrics
    )

    print("\nTesting vulnerability descriptions:")

    print("Vulnerability instances:", len(descriptions))

    assert len(descriptions) == sum(
        len(host.get("vulnerabilities", []))
        for host in data["network"]["hosts"]
    )

    assert all(
        item["port"] is not None
        for item in descriptions
    )

    print("Vulnerability description validation passed.")


def test_path_enumeration():

    graph = nx.MultiDiGraph()

    graph.add_edge("A", "B", key="V1")
    graph.add_edge("A", "B", key="V2")
    graph.add_edge("B", "C", key="V3")

    start_time = time.perf_counter()

    paths = list(
        nx.all_simple_edge_paths(
            graph,
            source="A",
            target="C"
        )
    )

    elapsed_time = time.perf_counter() - start_time

    print("\nTesting path enumeration:")

    pprint(paths)

    print("Number of paths:", len(paths))

    print(f"Computation time: {elapsed_time:.6f} seconds")

    assert len(paths) == 2

    print("Path enumeration test passed.")



def test_attack_graph(data, cvss_metrics):

    graph = build_attack_graph(data, cvss_metrics)

    print("\nTesting attack graph:")

    print("Graph type:", type(graph).__name__)
    print("Number of nodes:", graph.number_of_nodes())
    print("Number of edges:", graph.number_of_edges())

    expected_nodes = 2 * len(get_hosts(data)) + 1

    assert graph.number_of_nodes() == expected_nodes

    assert ("internet", "NONE") in graph

    edge_counts = Counter()
    access_counts = Counter()

    for source, target, attributes in graph.edges(data=True):

        edge_type = attributes["edge_type"]

        edge_counts[edge_type] += 1

        assert source != target

        if edge_type == "vulnerability":

            assert "cve" in attributes
            assert "metrics" in attributes

            access_counts[attributes["access"]] += 1

        elif edge_type == "misconfiguration":

            assert "misconfig_id" in attributes
            assert "description" in attributes

        elif edge_type == "trust":

            assert "trust_id" in attributes

            assert "required_privilege" in attributes

            assert "granted_privilege" in attributes

            assert attributes["reachable_ports"]

            assert has_required_privilege(
                source[1],
                attributes["required_privilege"]
            )

    print("\nEdge type statistics:")

    pprint(dict(edge_counts))

    print("\nVulnerability access statistics:")

    pprint(dict(access_counts))

    print("\nNode and edge validation passed.")

    print("\nTrust relationships excluded:")

    pprint(graph.graph["skipped_trusts"])


def test_path_ranking(ranked_paths, risk_results):

    expected_count = sum(
        result["path_count"]
        for result in risk_results.values()
    )

    assert len(ranked_paths) == expected_count

    for index in range(len(ranked_paths) - 1):

        assert (
            ranked_paths[index]["risk"]
            >= ranked_paths[index + 1]["risk"]
        )

    if ranked_paths:

        maximum_risk = max(
            result["target_risk"]
            for result in risk_results.values()
        )

        assert math.isclose(
            ranked_paths[0]["risk"],
            maximum_risk
        )

    print("\nPath ranking validation passed.")

def test_sensitivity_analysis(
    graph,
    enumeration_results,
    baseline_risks
):

    original_rates = deepcopy(NON_CVE_RATES)

    original_weights = deepcopy(IMPACT_WEIGHTS)

    original_profiles = deepcopy(
        NON_CVE_IMPACT_PROFILES
    )

    results = run_sensitivity_analysis(
        graph,
        enumeration_results,
        baseline_risks
    )

    assert NON_CVE_RATES == original_rates

    assert IMPACT_WEIGHTS == original_weights

    assert NON_CVE_IMPACT_PROFILES == original_profiles

    expected_count = (
        len(get_sensitivity_cases())
        * len(baseline_risks)
    )

    assert len(results) == expected_count

    for result in results:

        key = (
            result["scenario"],
            result["goal"]
        )

        assert (
            result["path_count"]
            == baseline_risks[key]["path_count"]
        )

        if result["experiment"] == "Baseline":

            assert abs(
                result["new_risk"]
                - result["baseline_risk"]
            ) < 1e-8

    print("\nSensitivity analysis validation passed.")

    print("Original configuration restored.")

    print("Total assessments:", len(results))

    return results

def test_mitigation_application():

    data = load_json(NETWORK_FILE)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    selected_ids = ["M01", "M16"]

    modified_data, changes = apply_mitigations(
        data,
        mitigations,
        selected_ids
    )

    print("\nTesting mitigation application:")

    pprint(changes)

    assert data == original_data

    assert modified_data != original_data

    assert changes["M01"]["removed"] == 1

    assert changes["M16"]["removed"] == 1

    print("Original network preserved.")

    print("Mitigation application validation passed.")

def test_network_mitigations():

    data = load_json(NETWORK_FILE)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    selected_ids = [
        "M10",
        "M11",
        "M12",
        "M13"
    ]

    modified_data, changes = apply_mitigations(
        data,
        mitigations,
        selected_ids
    )

    print("\nTesting network mitigations:")

    pprint(changes)

    assert data == original_data

    assert changes["M10"]["rules_added"] == 1

    assert changes["M11"]["rules_added"] == 3

    assert changes["M12"]["removed"] == 3

    assert changes["M13"]["rules_added"] == 3

    original_rules = data["network"]["firewall_rules"]

    modified_rules = modified_data["network"]["firewall_rules"]

    assert len(modified_rules) == len(original_rules) + 7

    remaining_trusts = {
        trust["id"]
        for trust in modified_data["network"]["trust_relations"]
    }

    removed_trusts = set(mitigations["M12"]["trusts"])

    assert remaining_trusts.isdisjoint(removed_trusts)

    print("Firewall rules validated.")

    print("Trust removal validated.")

    print("Original network preserved.")

    print("Network mitigation validation passed.")

def test_non_structural_mitigations():

    data = load_json(NETWORK_FILE)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    modified_data, changes = apply_mitigations(
        data,
        mitigations,
        ["M14", "M18"]
    )

    print("\nTesting non-structural mitigations:")

    pprint(changes)

    assert data == original_data

    assert modified_data["attack_time_factor"] == 2.0

    assert "M18" in modified_data["detection_measures"]

    assert (
        modified_data["network"]
        == original_data["network"]
    )

    print("Time scaling validated.")

    print("Detection measure recorded.")

    print("Network structure unchanged.")

    print("Original network preserved.")

    print("Non-structural mitigation validation passed.")


def test_residual_risk():

    data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    reconciled_data, _ = reconcile_service_inventory(
        data
    )

    original_data = deepcopy(reconciled_data)

    mitigations = load_mitigations(reconciled_data)

    baseline = evaluate_mitigation_subset(
        reconciled_data,
        cvss_metrics,
        mitigations,
        []
    )

    edr = evaluate_mitigation_subset(
        reconciled_data,
        cvss_metrics,
        mitigations,
        ["M14"]
    )

    ids = evaluate_mitigation_subset(
        reconciled_data,
        cvss_metrics,
        mitigations,
        ["M18"]
    )

    print("\nTesting residual risk:")

    assert baseline["cost"] == 0

    assert baseline["time_factor"] == 1.0

    assert baseline["node_count"] == 55

    assert baseline["edge_count"] == 179

    assert edr["cost"] == 45000

    assert ids["cost"] == 60000

    assert edr["time_factor"] == 2.0

    assert ids["time_factor"] == 1.0

    assert (
        baseline["edge_count"]
        == edr["edge_count"]
        == ids["edge_count"]
    )

    for key, result in baseline["risk_results"].items():

        baseline_risk = result["target_risk"]

        edr_result = edr["risk_results"][key]

        ids_result = ids["risk_results"][key]

        assert (
            result["path_count"]
            == edr_result["path_count"]
            == ids_result["path_count"]
        )

        assert math.isclose(
            ids_result["target_risk"],
            baseline_risk
        )

        if baseline_risk > 0:

            assert edr_result["target_risk"] < baseline_risk

        print(f"\nScenario: {key[0]} - Goal: {key[1]}")

        print(f"Baseline: {baseline_risk:.6f}")

        print(
            f"EDR: {edr_result['target_risk']:.6f}"
        )

        print(
            f"IDS: {ids_result['target_risk']:.6f}"
        )

    assert reconciled_data == original_data

    assert math.isclose(
        baseline["risk_results"][("S1", "G3")]["target_risk"],
        1.302507,
        abs_tol=1e-6
    )

    assert math.isclose(
        baseline["risk_results"][("S2", "G3")]["target_risk"],
        2.137891,
        abs_tol=1e-6
    )

    print("\nOriginal network preserved.")

    print("Residual risk validation passed.")

def test_individual_mitigations():

    data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    data, _ = reconcile_service_inventory(data)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    baseline = evaluate_mitigation_subset(
        data,
        cvss_metrics,
        mitigations,
        []
    )

    results = evaluate_individual_mitigations(
        data,
        cvss_metrics,
        mitigations,
        baseline
    )

    assert len(results) == 18

    baseline_risk = calculate_total_risk(baseline)

    baseline_paths = calculate_total_paths(baseline)

    for result in results:

        assert result["risk_reduction"] >= -1e-8

        assert (
            result["residual_risk"]
            <= baseline_risk + 1e-8
        )

        assert (
            result["surviving_paths"]
            <= baseline_paths
        )

        assert (
            result["remaining_edges"]
            <= baseline["edge_count"]
        )

    assert data == original_data

    print("\nIndividual mitigation validation passed.")

    print("Mitigations evaluated:", len(results))

def test_greedy_selection():

    data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    data, _ = reconcile_service_inventory(data)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    baseline = evaluate_mitigation_subset(
        data,
        cvss_metrics,
        mitigations,
        []
    )

    print("\nTesting greedy optimization:")

    for budget in (74010, 148020):

        result = greedy_selection(
            data,
            cvss_metrics,
            mitigations,
            baseline,
            budget
        )

        selected = result["selected_mitigations"]

        assert result["cost"] <= budget

        assert result["remaining_budget"] >= 0

        assert len(selected) == len(set(selected))

        assert result["cost"] == sum(
            mitigations[mid]["cost"]
            for mid in selected
        )

        assert (
            result["residual_risk"]
            <= calculate_total_risk(baseline)
        )

        assert (
            result["surviving_paths"]
            <= calculate_total_paths(baseline)
        )

        assert selected[0] == "M03"

        previous_risk = calculate_total_risk(
            baseline
        )

        for step in result["steps"]:

            assert step["risk_reduction"] > 0

            assert step["residual_risk"] < previous_risk

            previous_risk = step["residual_risk"]

        print(f"\nBudget: EUR {budget:,}")

        print("Selected:", selected)

        print(
            f"Residual risk: "
            f"{result['residual_risk']:.6f}"
        )

        print("Budget constraint validated.")

    assert data == original_data

    print("\nOriginal network preserved.")

    print("Greedy optimization validation passed.")

def test_brute_force_selection():

    data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    data, _ = reconcile_service_inventory(data)

    original_data = deepcopy(data)

    mitigations = load_mitigations(data)

    baseline = evaluate_mitigation_subset(
        data,
        cvss_metrics,
        mitigations,
        []
    )

    individual_results = evaluate_individual_mitigations(
        data,
        cvss_metrics,
        mitigations,
        baseline
    )

    candidates, excluded = prune_mitigations(
        mitigations,
        individual_results,
        baseline
    )

    print("\nTesting brute-force optimization:")

    assert len(candidates) == 10

    assert len(excluded) == 8

    assert "M01" in candidates

    assert "M15" in candidates

    assert "M17" in candidates

    assert "M18" in excluded

    print("Mitigation pruning validated.")

    small_catalogue = {
        mid: mitigations[mid]
        for mid in (
            "M01", "M02", "M03",
            "M17", "M18"
        )
    }

    small_results = [
        result
        for result in individual_results
        if result["id"] in small_catalogue
    ]

    budget = 70000

    result = brute_force_selection(
        data,
        cvss_metrics,
        small_catalogue,
        baseline,
        budget,
        small_results
    )

    exhaustive_scores = []

    for size in range(len(small_catalogue) + 1):

        for subset in combinations(
            sorted(small_catalogue),
            size
        ):

            cost = sum(
                small_catalogue[mid]["cost"]
                for mid in subset
            )

            if cost > budget:
                continue

            evaluation = evaluate_mitigation_subset(
                data,
                cvss_metrics,
                small_catalogue,
                subset
            )

            exhaustive_scores.append((
                calculate_total_risk(evaluation),
                cost,
                subset
            ))

    expected = min(exhaustive_scores)

    actual = (
        result["residual_risk"],
        result["cost"],
        tuple(result["selected_mitigations"])
    )

    assert actual == expected

    assert result["cost"] <= budget

    assert (
        result["evaluated_subsets"]
        + result["over_budget_subsets"]
        == result["pruned_search_space"]
    )

    assert data == original_data

    print("Unpruned optimum:", expected)

    print("Pruned optimum:", actual)

    print("Original network preserved.")

    print("Brute-force optimization validation passed.")

def test_criticality_analysis():

    data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    data, _ = reconcile_service_inventory(data)

    mitigations = load_mitigations(data)

    graph = build_attack_graph(
        data,
        cvss_metrics
    )

    baseline = evaluate_mitigation_subset(
        data,
        cvss_metrics,
        mitigations,
        []
    )

    results = analyze_criticality(
        graph,
        data,
        cvss_metrics,
        baseline
    )

    assert results["total_paths"] == 30

    assert len(results["edges"]) == 179

    assert len(results["vulnerabilities"]) == 24

    for result in (
        results["edges"] + results["vulnerabilities"]
    ):

        assert 0 <= result["affected_paths"] <= 30

        assert (
            result["affected_paths"]
            + result["remaining_paths"]
            == 30
        )

    critical_edge = results["edges"][0]

    modified_graph = graph.copy()

    modified_graph.remove_edge(
        critical_edge["source"],
        critical_edge["target"],
        critical_edge["key"]
    )

    enumeration = evaluate_scenarios(
        modified_graph,
        data,
        cutoff=None
    )

    surviving_paths = sum(
        result["path_count"]
        for result in enumeration.values()
    )

    assert (
        surviving_paths
        == critical_edge["remaining_paths"]
    )

    assert graph.number_of_edges() == 179

    print("\nTesting criticality analysis:")

    print("Edges analysed:", len(results["edges"]))

    print(
        "Vulnerabilities analysed:",
        len(results["vulnerabilities"])
    )

    print("Critical edge removal validated.")

    print("Original graph preserved.")

    print("Criticality analysis validation passed.")






























def main():

    network_data = load_json(NETWORK_FILE)

    cvss_metrics = load_json(CVSS_FILE)

    test_reachability()
    test_privilege_model()
    test_path_enumeration()

    test_attack_graph(
        network_data,
        cvss_metrics
    )

    test_vulnerability_descriptions(
        network_data,
        cvss_metrics
    )

    reconciled_data, _ = reconcile_service_inventory(
        network_data
    )

    test_attack_graph(
        reconciled_data,
        cvss_metrics
    )

    test_attack_rate()
    test_mtao()
    test_likelihood()
    test_impact()
    test_edge_attack_rate()
    test_edge_impact()
    test_path_risk()
    test_target_risk()

    graph = build_attack_graph(
        reconciled_data,
        cvss_metrics
    )

    enumeration_results = evaluate_scenarios(
        graph,
        reconciled_data,
        cutoff=None
    )

    risk_results = evaluate_risks(
        graph,
        enumeration_results
    )

    ranked_paths = rank_all_paths(
        risk_results
    )

    test_path_ranking(
        ranked_paths,
        risk_results
    )

    test_sensitivity_analysis(
        graph,
        enumeration_results,
        risk_results
    )

    print("\nAll attack graph tests passed.")

    test_mitigation_application()

    test_network_mitigations()

    test_non_structural_mitigations()

    test_residual_risk()

    test_individual_mitigations()

    test_greedy_selection()

    test_brute_force_selection()

    test_criticality_analysis()






if __name__ == "__main__":
    main()