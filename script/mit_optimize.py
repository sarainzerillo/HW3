import time

from mit_risk import (
    evaluate_mitigation_subset,
    calculate_total_risk,
    calculate_total_paths
)

from itertools import combinations

EPSILON = 1e-10

def greedy_selection(
    data,
    cvss_metrics,
    mitigations,
    baseline,
    budget
):

    start_time = time.perf_counter()

    selected = []

    remaining_budget = budget

    current_evaluation = baseline

    steps = []

    while True:

        current_risk = calculate_total_risk(
            current_evaluation
        )

        best_candidate = None

        best_efficiency = 0.0

        for mitigation_id, mitigation in sorted(
            mitigations.items()
        ):

            if mitigation_id in selected:
                continue

            cost = mitigation["cost"]

            if cost > remaining_budget:
                continue

            candidate_ids = selected + [
                mitigation_id
            ]

            evaluation = evaluate_mitigation_subset(
                data,
                cvss_metrics,
                mitigations,
                candidate_ids
            )

            new_risk = calculate_total_risk(
                evaluation
            )

            risk_reduction = current_risk - new_risk

            if risk_reduction <= EPSILON:
                continue

            efficiency = risk_reduction / cost

            if (
                best_candidate is None
                or efficiency > best_efficiency
            ):

                best_efficiency = efficiency

                best_candidate = {
                    "id": mitigation_id,
                    "cost": cost,
                    "risk_reduction": risk_reduction,
                    "efficiency": efficiency,
                    "evaluation": evaluation
                }

        if best_candidate is None:
            break

        selected.append(best_candidate["id"])

        remaining_budget -= best_candidate["cost"]

        current_evaluation = best_candidate[
            "evaluation"
        ]

        steps.append({
            "iteration": len(selected),
            "mitigation": best_candidate["id"],
            "cost": best_candidate["cost"],
            "risk_reduction": best_candidate[
                "risk_reduction"
            ],
            "efficiency": best_candidate[
                "efficiency"
            ],
            "remaining_budget": remaining_budget,
            "residual_risk": calculate_total_risk(
                current_evaluation
            )
        })

    elapsed_time = time.perf_counter() - start_time

    return {
        "algorithm": "greedy",
        "budget": budget,
        "selected_mitigations": selected,
        "cost": budget - remaining_budget,
        "remaining_budget": remaining_budget,
        "residual_risk": calculate_total_risk(
            current_evaluation
        ),
        "surviving_paths": calculate_total_paths(
            current_evaluation
        ),
        "evaluation": current_evaluation,
        "steps": steps,
        "computation_time": elapsed_time
    }

def prune_mitigations(
    mitigations,
    individual_results,
    baseline
):

    baseline_paths = calculate_total_paths(baseline)

    candidates = []

    excluded = {}

    results_by_id = {
        result["id"]: result
        for result in individual_results
    }

    for mitigation_id, mitigation in sorted(
        mitigations.items()
    ):

        mitigation_type = mitigation["type"]

        result = results_by_id[mitigation_id]

        if mitigation_type == "detect_only":

            excluded[mitigation_id] = (
                "Detection only"
            )

        elif (
            mitigation_type in (
                "patch",
                "fix_misconfig",
                "remove_trust"
            )
            and result["surviving_paths"] == baseline_paths
        ):

            excluded[mitigation_id] = (
                "No effect on baseline paths"
            )

        else:

            candidates.append(mitigation_id)

    return candidates, excluded

def validate_optimization_results(
    greedy_results,
    brute_force_results
):

    for percentage, greedy in greedy_results.items():

        exact = brute_force_results[percentage]

        assert greedy["cost"] <= greedy["budget"]

        assert exact["cost"] <= exact["budget"]

        assert (
            exact["residual_risk"]
            <= greedy["residual_risk"] + EPSILON
        )

        assert (
            exact["evaluated_subsets"]
            + exact["over_budget_subsets"]
            == exact["pruned_search_space"]
        )

    assert (
        brute_force_results[60]["residual_risk"]
        <= brute_force_results[30]["residual_risk"]
        + EPSILON
    )

    print("\nOptimization comparison validated.")


def brute_force_selection(
    data,
    cvss_metrics,
    mitigations,
    baseline,
    budget,
    individual_results
):

    start_time = time.perf_counter()

    candidates, excluded = prune_mitigations(
        mitigations,
        individual_results,
        baseline
    )

    best_evaluation = baseline

    best_ids = ()

    best_risk = calculate_total_risk(baseline)

    best_cost = 0

    evaluated_subsets = 1

    over_budget_subsets = 0

    for size in range(1, len(candidates) + 1):

        for subset in combinations(candidates, size):

            cost = sum(
                mitigations[mid]["cost"]
                for mid in subset
            )

            if cost > budget:

                over_budget_subsets += 1

                continue

            evaluation = evaluate_mitigation_subset(
                data,
                cvss_metrics,
                mitigations,
                subset
            )

            evaluated_subsets += 1

            risk = calculate_total_risk(evaluation)

            candidate_score = (
                risk,
                cost,
                subset
            )

            best_score = (
                best_risk,
                best_cost,
                best_ids
            )

            if candidate_score < best_score:

                best_evaluation = evaluation

                best_ids = subset

                best_risk = risk

                best_cost = cost

    elapsed_time = time.perf_counter() - start_time

    return {
        "algorithm": "brute_force",
        "budget": budget,
        "selected_mitigations": list(best_ids),
        "cost": best_cost,
        "remaining_budget": budget - best_cost,
        "residual_risk": best_risk,
        "surviving_paths": calculate_total_paths(
            best_evaluation
        ),
        "evaluation": best_evaluation,
        "steps": [],
        "candidate_mitigations": candidates,
        "excluded_mitigations": excluded,
        "original_search_space": 2 ** len(mitigations),
        "pruned_search_space": 2 ** len(candidates),
        "evaluated_subsets": evaluated_subsets,
        "over_budget_subsets": over_budget_subsets,
        "computation_time": elapsed_time
    }

def print_optimization_result(result):

    print("\nOptimization results:")

    print("Algorithm:", result["algorithm"])

    print(f"Budget: EUR {result['budget']:,}")

    if result["steps"]:
        print("\nSelection steps:")

    for step in result["steps"]:

        print(f"\nIteration: {step['iteration']}")

        print("Selected:", step["mitigation"])

        print(f"Cost: EUR {step['cost']:,}")

        print(
            f"Marginal risk reduction: "
            f"{step['risk_reduction']:.6f}"
        )

        print(
            f"Residual risk: "
            f"{step['residual_risk']:.6f}"
        )

        print(
            f"Remaining budget: "
            f"EUR {step['remaining_budget']:,}"
        )

    print("\nFinal mitigation plan:")

    print(
        "Selected mitigations:",
        result["selected_mitigations"]
    )

    print(f"Total cost: EUR {result['cost']:,}")

    print(
        f"Remaining budget: "
        f"EUR {result['remaining_budget']:,}"
    )

    print(
        f"Residual risk: "
        f"{result['residual_risk']:.6f}"
    )

    print(
        "Surviving paths:",
        result["surviving_paths"]
    )

    print(
        f"Computation time: "
        f"{result['computation_time']:.6f} seconds"
    )

    if result["algorithm"] == "brute_force":

        print("\nSearch statistics:")

        print(
            "Original search space:",
            result["original_search_space"]
        )

        print(
            "Pruned search space:",
            result["pruned_search_space"]
        )

        print(
            "Candidate mitigations:",
            result["candidate_mitigations"]
        )

        print("\nExcluded mitigations:")

        for mid, reason in result[
            "excluded_mitigations"
        ].items():

            print(f"{mid}: {reason}")

        print(
            "\nEvaluated subsets:",
            result["evaluated_subsets"]
        )

        print(
            "Over-budget subsets:",
            result["over_budget_subsets"]
        )