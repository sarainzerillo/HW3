import csv
import json

from collections import Counter

from config import (
    OUTPUT_DIR,
    MTAO_MIN,
    IMPACT_WEIGHTS,
    NON_CVE_RATES,
    NON_CVE_IMPACT_PROFILES
)

from data import save_json

def export_ranked_paths(ranked_paths):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / "attack_paths.csv"

    fieldnames = [
        "rank",
        "scenario",
        "goal",
        "length",
        "mtao",
        "likelihood",
        "impact",
        "risk",
        "path",
        "attack_rates"
    ]

    with open(
        filepath,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for result in ranked_paths:

            row = result.copy()

            row["path"] = json.dumps(row["path"])

            row["attack_rates"] = json.dumps(
                row["attack_rates"]
            )

            writer.writerow(row)

    print(f"Ranked paths exported to: {filepath}")

def export_json_results(
    graph,
    risk_results,
    ranked_paths
):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / "attack_results.json"

    data = {
        "graph_statistics": {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "edge_types": dict(
                Counter(
                    attributes["edge_type"]
                    for _, _, attributes
                    in graph.edges(data=True)
                )
            ),
            "skipped_trusts": graph.graph.get(
                "skipped_trusts", []
            )
        },
        "methodology": {
            "cutoff": None,
            "mtao_min": MTAO_MIN,
            "impact_weights": IMPACT_WEIGHTS,
            "non_cve_rates": NON_CVE_RATES,
            "non_cve_impact_profiles": NON_CVE_IMPACT_PROFILES
        },
        "target_risks": [],
        "ranked_paths": ranked_paths
    }

    for (scenario, goal), result in risk_results.items():

        data["target_risks"].append({
            "scenario": scenario,
            "goal": goal,
            "reachable": result["reachable"],
            "path_count": result["path_count"],
            "computation_time": result["computation_time"],
            "target_risk": result["target_risk"]
        })

    save_json(data, filepath)

    print(f"JSON results exported to: {filepath}")

def export_target_risks(risk_results):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / "target_risks.csv"

    fieldnames = [
        "scenario",
        "goal",
        "reachable",
        "path_count",
        "computation_time",
        "target_risk"
    ]

    with open(
        filepath,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for (scenario, goal), result in risk_results.items():

            writer.writerow({
                "scenario": scenario,
                "goal": goal,
                "reachable": result["reachable"],
                "path_count": result["path_count"],
                "computation_time": result["computation_time"],
                "target_risk": result["target_risk"]
            })

    print(f"Target risks exported to: {filepath}")

def export_sensitivity_results(results):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    filepath = OUTPUT_DIR / "sensitivity_analysis.csv"

    fieldnames = [
        "experiment",
        "scenario",
        "goal",
        "baseline_risk",
        "new_risk",
        "percentage_change",
        "path_count"
    ]

    with open(
        filepath,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        writer.writerows(results)

    print(
        f"Sensitivity results exported to: {filepath}"
    )