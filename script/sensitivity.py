from copy import deepcopy
from unittest.mock import patch

from config import (
    NON_CVE_RATES,
    IMPACT_WEIGHTS,
    NON_CVE_IMPACT_PROFILES
)

from risk import (
    evaluate_risks,
    rank_all_paths
)

def get_sensitivity_cases():

    cases = [
        (
            "Baseline",
            {},
            {},
            {}
        ),
        (
            "Misconfiguration rate -25%",
            {"misconfiguration": 0.1875},
            {},
            {}
        ),
        (
            "Misconfiguration rate +25%",
            {"misconfiguration": 0.3125},
            {},
            {}
        ),
        (
            "Trust rate -25%",
            {"trust": 0.30},
            {},
            {}
        ),
        (
            "Trust rate +25%",
            {"trust": 0.50},
            {},
            {}
        ),
        (
            "LOW impact = 0.25",
            {},
            {"LOW": 0.25},
            {}
        ),
        (
            "LOW impact = 0.50",
            {},
            {"LOW": 0.50},
            {}
        ),
        (
            "USER confidentiality LOW",
            {},
            {},
            {
                "USER": {
                    **NON_CVE_IMPACT_PROFILES["USER"],
                    "C": "LOW"
                }
            }
        ),
        (
            "USER integrity NONE",
            {},
            {},
            {
                "USER": {
                    **NON_CVE_IMPACT_PROFILES["USER"],
                    "I": "NONE"
                }
            }
        ),
        (
            "ROOT availability LOW",
            {},
            {},
            {
                "ROOT": {
                    **NON_CVE_IMPACT_PROFILES["ROOT"],
                    "A": "LOW"
                }
            }
        )
    ]

    return cases

def calculate_percentage_change(baseline, new_value):

    if baseline == 0:

        if new_value == 0:
            return 0.0

        return None

    return (
        (new_value - baseline)
        / baseline
    ) * 100

def run_sensitivity_analysis(
    graph,
    enumeration_results,
    baseline_risks
):

    results = []

    for (
        name,
        rate_changes,
        weight_changes,
        profile_changes
    ) in get_sensitivity_cases():

        with (
            patch.dict(
                NON_CVE_RATES,
                rate_changes
            ),
            patch.dict(
                IMPACT_WEIGHTS,
                weight_changes
            ),
            patch.dict(
                NON_CVE_IMPACT_PROFILES,
                profile_changes
            )
        ):

            new_risks = evaluate_risks(
                graph,
                enumeration_results
            )

            for key, result in new_risks.items():

                scenario, goal = key

                baseline = baseline_risks[key]["target_risk"]

                new_risk = result["target_risk"]

                percentage_change = calculate_percentage_change(
                    baseline,
                    new_risk
                )

                results.append({
                    "experiment": name,
                    "scenario": scenario,
                    "goal": goal,
                    "baseline_risk": baseline,
                    "new_risk": new_risk,
                    "percentage_change": percentage_change,
                    "path_count": result["path_count"]
                })

    return results

def print_sensitivity_results(results):


    print("\nSensitivity analysis:")

    for result in results:

        if result["path_count"] == 0:
            continue

        print(f"\nExperiment: {result['experiment']}")

        print(
            f"Scenario: {result['scenario']}"
            f" - Goal: {result['goal']}"
        )

        print(
            f"Baseline risk: "
            f"{result['baseline_risk']:.6f}"
        )

        print(
            f"New risk: "
            f"{result['new_risk']:.6f}"
        )

        change = result["percentage_change"]

        if change is not None:

            print(
                f"Risk variation: {change:+.2f}%"
            )

        else:

            print("Risk variation: undefined")


