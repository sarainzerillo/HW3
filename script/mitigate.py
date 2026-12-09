from config import NETWORK_FILE

from data import load_json
from graph import build_attack_graph

from mit_criticality import (
    analyze_criticality,
    print_criticality_results
)

from mit_export import (
    export_csv,
    build_optimization_summary,
    export_mitigation_results
)

from mit_optimize import (
    greedy_selection,
    print_optimization_result
)

from mit_export import (
    build_comparison_rows,
    print_comparison_rows
)

from mit_optimize import validate_optimization_results

from mit_optimize import (
    greedy_selection,
    brute_force_selection,
    print_optimization_result
)

from mit_catalogue import (
    load_mitigations,
    calculate_total_cost,
    calculate_budgets,
    print_mitigation_statistics
)


from config import CVSS_FILE

from graph import reconcile_service_inventory

from mit_risk import (
    evaluate_mitigation_subset,
    calculate_total_risk,
    calculate_total_paths,
    evaluate_individual_mitigations,
    print_individual_mitigations
)

def main():

    network_data = load_json(NETWORK_FILE)

    mitigations = load_mitigations(network_data)

    total_cost = calculate_total_cost(mitigations)

    declared_cost = network_data["total_mitigation_cost"]

    if total_cost != declared_cost:

        raise ValueError(
            "Calculated mitigation cost does not "
            "match the declared total"
        )

    budgets = calculate_budgets(total_cost)

    print_mitigation_statistics(
        mitigations,
        budgets
    )

    cvss_metrics = load_json(CVSS_FILE)

    reconciled_data, _ = reconcile_service_inventory(
        network_data
    )

    baseline = evaluate_mitigation_subset(
        reconciled_data,
        cvss_metrics,
        mitigations,
        []
    )

    print("\nBaseline assessment:")

    print(
        f"Total risk: "
        f"{calculate_total_risk(baseline):.6f}"
    )

    print(
        "Total paths:",
        calculate_total_paths(baseline)
    )

    individual_results = evaluate_individual_mitigations(
        reconciled_data,
        cvss_metrics,
        mitigations,
        baseline
    )

    print_individual_mitigations(
        individual_results
    )

    greedy_results = {}

    for percentage, budget in budgets.items():

        print(f"\nGreedy optimization - {percentage}%")

        result = greedy_selection(
            reconciled_data,
            cvss_metrics,
            mitigations,
            baseline,
            budget
        )

        greedy_results[percentage] = result

        print_optimization_result(result)

    brute_force_results = {}

    for percentage, budget in budgets.items():

        print(
            f"\nBrute-force optimization - "
            f"{percentage}%"
        )

        result = brute_force_selection(
            reconciled_data,
            cvss_metrics,
            mitigations,
            baseline,
            budget,
            individual_results
        )

        brute_force_results[percentage] = result

        print_optimization_result(result)

    validate_optimization_results(
        greedy_results,
        brute_force_results 
    )

    comparison_rows = build_comparison_rows(
        baseline,
        greedy_results,
        brute_force_results
    )

    assert len(comparison_rows) == 24

    print_comparison_rows(comparison_rows)

    baseline_graph = build_attack_graph(
        reconciled_data,
        cvss_metrics
    )

    criticality_results = analyze_criticality(
        baseline_graph,
        reconciled_data,
        cvss_metrics,
        baseline
    )

    print_criticality_results(
        criticality_results
    )

    optimization_summary = build_optimization_summary(
        baseline,
        greedy_results,
        brute_force_results
    )

    export_csv(
        optimization_summary,
        "mitigation_summary.csv"
    )

    export_csv(
        comparison_rows,
        "mitigation_comparison.csv"
    )

    export_csv(
        individual_results,
        "individual_mitigations.csv"
    )

    export_csv(
        criticality_results["edges"],
        "edge_criticality.csv"
    )

    export_csv(
        criticality_results["vulnerabilities"],
        "vulnerability_criticality.csv"
    )

    export_mitigation_results(
        optimization_summary,
        comparison_rows,
        individual_results,
        criticality_results,
        brute_force_results
    )


    


if __name__ == "__main__":
    main()

