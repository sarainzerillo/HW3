from mit_risk import calculate_total_risk
import csv
import json

from config import OUTPUT_DIR


def build_comparison_rows(
    baseline,
    greedy_results,
    brute_force_results
):

    rows = []

    algorithms = {
        "greedy": greedy_results,
        "brute_force": brute_force_results
    }

    for algorithm, results in algorithms.items():

        for percentage, result in results.items():

            residual_results = result[
                "evaluation"
            ]["risk_results"]

            for key, original in baseline[
                "risk_results"
            ].items():

                scenario, goal = key

                residual = residual_results[key]

                rows.append({
                    "algorithm": algorithm,
                    "budget_percentage": percentage,
                    "budget": result["budget"],
                    "cost": result["cost"],
                    "scenario": scenario,
                    "goal": goal,
                    "baseline_risk": original["target_risk"],
                    "residual_risk": residual["target_risk"],
                    "baseline_paths": original["path_count"],
                    "surviving_paths": residual["path_count"],
                    "risk_reduction": (
                        original["target_risk"]
                        - residual["target_risk"]
                    )
                })

    return rows

def print_comparison_rows(rows):

    print("\nBefore-and-after comparison:")

    for row in rows:

        print(
            f"{row['algorithm']:12} | "
            f"{row['budget_percentage']}% | "
            f"{row['scenario']} | "
            f"{row['goal']} | "
            f"Risk: "
            f"{row['baseline_risk']:.6f} -> "
            f"{row['residual_risk']:.6f} | "
            f"Paths: "
            f"{row['baseline_paths']} -> "
            f"{row['surviving_paths']} | "
            f"Cost: EUR {row['cost']:,}"
        )

def export_csv(rows, filename):

    if not rows:
        raise ValueError("No rows to export")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / filename

    with open(
        filepath,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()

        for row in rows:

            serialized_row = {
                key: json.dumps(value)
                if isinstance(value, (list, tuple, dict))
                else value
                for key, value in row.items()
            }

            writer.writerow(serialized_row)

    print(f"Results exported to: {filepath}")

def build_optimization_summary(
    baseline,
    greedy_results,
    brute_force_results
):

    rows = []

    baseline_risk = calculate_total_risk(baseline)

    algorithms = {
        "greedy": greedy_results,
        "brute_force": brute_force_results
    }

    for algorithm, results in algorithms.items():

        for percentage, result in results.items():

            residual_risk = result["residual_risk"]

            reduction = baseline_risk - residual_risk

            percentage_reduction = (
                reduction / baseline_risk * 100
                if baseline_risk > 0 else 0.0
            )

            rows.append({
                "algorithm": algorithm,
                "budget_percentage": percentage,
                "budget": result["budget"],
                "selected_mitigations": result[
                    "selected_mitigations"
                ],
                "cost": result["cost"],
                "remaining_budget": result[
                    "remaining_budget"
                ],
                "baseline_risk": baseline_risk,
                "residual_risk": residual_risk,
                "risk_reduction": reduction,
                "risk_reduction_percentage": (
                    percentage_reduction
                ),
                "surviving_paths": result[
                    "surviving_paths"
                ],
                "computation_time": result[
                    "computation_time"
                ],
                "evaluated_subsets": result.get(
                    "evaluated_subsets"
                )
            })

    return rows

def export_mitigation_results(
    optimization_summary,
    comparison_rows,
    individual_results,
    criticality_results,
    brute_force_results
):

    search_statistics = []

    for percentage, result in brute_force_results.items():

        search_statistics.append({
            "budget_percentage": percentage,
            "original_search_space": result[
                "original_search_space"
            ],
            "pruned_search_space": result[
                "pruned_search_space"
            ],
            "candidate_mitigations": result[
                "candidate_mitigations"
            ],
            "excluded_mitigations": result[
                "excluded_mitigations"
            ],
            "evaluated_subsets": result[
                "evaluated_subsets"
            ],
            "over_budget_subsets": result[
                "over_budget_subsets"
            ]
        })

    output = {
        "methodology": {
            "objective": "sum_of_scenario_goal_risks",
            "scenario_goal_weights": "equal",
            "secondary_objective": "minimize_cost",
            "optimization_methods": [
                "greedy",
                "pruned_brute_force"
            ]
        },
        "optimization_summary": optimization_summary,
        "before_after_comparison": comparison_rows,
        "individual_mitigations": individual_results,
        "criticality": criticality_results,
        "search_statistics": search_statistics
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / "mitigation_results.json"

    with open(
        filepath,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(output, file, indent=4)

    print(f"Results exported to: {filepath}")

    