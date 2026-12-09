from graph import build_attack_graph

from paths import evaluate_scenarios

from risk import evaluate_risks

from mit_apply import apply_mitigations

def evaluate_mitigation_subset(
    data,
    cvss_metrics,
    mitigations,
    selected_ids
):

    selected_ids = list(dict.fromkeys(selected_ids))

    modified_data, changes = apply_mitigations(
        data,
        mitigations,
        selected_ids
    )

    graph = build_attack_graph(
        modified_data,
        cvss_metrics
    )

    enumeration_results = evaluate_scenarios(
        graph,
        modified_data,
        cutoff=None
    )

    time_factor = modified_data.get(
        "attack_time_factor",
        1.0
    )

    risk_results = evaluate_risks(
        graph,
        enumeration_results,
        time_factor=time_factor
    )

    total_cost = sum(
        mitigations[mid]["cost"]
        for mid in selected_ids
    )

    return {
        "selected_mitigations": selected_ids,
        "cost": total_cost,
        "changes": changes,
        "time_factor": time_factor,
        "node_count": graph.number_of_nodes(),
        "edge_count": graph.number_of_edges(),
        "risk_results": risk_results
    }

def calculate_total_risk(evaluation):

    return sum(
        result["target_risk"]
        for result in evaluation["risk_results"].values()
    )

def calculate_total_paths(evaluation):

    return sum(
        result["path_count"]
        for result in evaluation["risk_results"].values()
    )

def calculate_risk_reduction(baseline, mitigated):

    baseline_risk = calculate_total_risk(baseline)

    mitigated_risk = calculate_total_risk(mitigated)

    return baseline_risk - mitigated_risk


def calculate_cost_effectiveness(baseline, mitigated):

    risk_reduction = calculate_risk_reduction(
        baseline,
        mitigated
    )

    cost = mitigated["cost"]

    if cost <= 0:
        return 0.0

    return risk_reduction / cost

def evaluate_individual_mitigations(
    data,
    cvss_metrics,
    mitigations,
    baseline
):

    results = []

    for mitigation_id, mitigation in mitigations.items():

        evaluation = evaluate_mitigation_subset(
            data,
            cvss_metrics,
            mitigations,
            [mitigation_id]
        )

        residual_risk = calculate_total_risk(
            evaluation
        )

        risk_reduction = calculate_risk_reduction(
            baseline,
            evaluation
        )

        efficiency = calculate_cost_effectiveness(
            baseline,
            evaluation
        )

        results.append({
            "id": mitigation_id,
            "name": mitigation["name"],
            "type": mitigation["type"],
            "cost": evaluation["cost"],
            "residual_risk": residual_risk,
            "risk_reduction": risk_reduction,
            "efficiency": efficiency,
            "surviving_paths": calculate_total_paths(
                evaluation
            ),
            "remaining_edges": evaluation["edge_count"]
        })

    results.sort(
        key=lambda item: item["efficiency"],
        reverse=True
    )

    return results


def print_individual_mitigations(results):

    print("\nIndividual mitigation assessment:")

    for result in results:

        print(f"\nMitigation: {result['id']}")

        print("Name:", result["name"])

        print("Type:", result["type"])

        print(f"Cost: EUR {result['cost']:,}")

        print(
            f"Residual risk: "
            f"{result['residual_risk']:.6f}"
        )

        print(
            f"Risk reduction: "
            f"{result['risk_reduction']:.6f}"
        )

        print(
            f"Risk reduction per euro: "
            f"{result['efficiency']:.10f}"
        )

        print(
            "Surviving paths:",
            result["surviving_paths"]
        )

        print(
            "Remaining edges:",
            result["remaining_edges"]
        )