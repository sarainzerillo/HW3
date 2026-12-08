import math

from config import (
    AV_WEIGHTS,
    AC_WEIGHTS,
    PR_WEIGHTS,
    UI_WEIGHTS,
    MTAO_MIN,
    IMPACT_WEIGHTS,
    NON_CVE_RATES,
    NON_CVE_IMPACT_PROFILES
)



def calculate_attack_rate(metrics):

    av = AV_WEIGHTS[metrics["AV"]]

    ac = AC_WEIGHTS[metrics["AC"]]

    pr = PR_WEIGHTS[metrics["S"]][metrics["PR"]]

    ui = UI_WEIGHTS[metrics["UI"]]

    attack_rate = av * ac * pr * ui

    return attack_rate


def calculate_mtao(attack_rates):

    if not attack_rates:
        raise ValueError("Empty attack path")

    mtao = 0.0

    for rate in attack_rates:

        if rate <= 0:
            raise ValueError("Invalid attack rate")

        mtao += 1 / rate

    return mtao


def calculate_likelihood(mtao):

    if mtao <= MTAO_MIN:
        raise ValueError(
            "MTAO must be greater than MTAO_MIN"
        )

    ratio = (mtao - MTAO_MIN) / mtao

    likelihood = -20 * math.log10(ratio)

    return likelihood


def calculate_impact(metrics):

    confidentiality = IMPACT_WEIGHTS[metrics["C"]]

    integrity = IMPACT_WEIGHTS[metrics["I"]]

    availability = IMPACT_WEIGHTS[metrics["A"]]

    impact = (
        confidentiality
        + integrity
        + availability
    )

    return impact


def calculate_target_risk(path_results):

    if not path_results:
        return 0.0

    return max(
        result["risk"]
        for result in path_results
    )


def calculate_path_risk(graph, path, time_factor=1.0):

    if not path:
        raise ValueError("Empty attack path")

    if not math.isfinite(time_factor) or time_factor < 1:
        raise ValueError("Invalid time scaling factor")

    attack_rates = []

    for source, target, key in path:

        attributes = graph.edges[source, target, key]

        rate = get_edge_attack_rate(attributes) / time_factor


        attack_rates.append(rate)

    mtao = calculate_mtao(attack_rates)

    likelihood = calculate_likelihood(mtao)

    last_source, last_target, last_key = path[-1]

    last_attributes = graph.edges[
        last_source,
        last_target,
        last_key
    ]

    impact = get_edge_impact(last_attributes)

    risk = likelihood * impact

    return {
        "path": path,
        "length": len(path),
        "attack_rates": attack_rates,
        "mtao": mtao,
        "likelihood": likelihood,
        "impact": impact,
        "risk": risk
    }


def get_edge_impact(attributes):

    edge_type = attributes["edge_type"]

    if edge_type == "vulnerability":

        return calculate_impact(
            attributes["metrics"]
        )

    elif edge_type in ("misconfiguration", "trust"):

        privilege = attributes["granted_privilege"]

        profile = NON_CVE_IMPACT_PROFILES[privilege]

        return calculate_impact(profile)

    raise ValueError(
        f"Unknown edge type: {edge_type}"
    )


def get_edge_attack_rate(attributes):

    edge_type = attributes["edge_type"]

    if edge_type == "vulnerability":

        return calculate_attack_rate(
            attributes["metrics"]
        )

    elif edge_type in NON_CVE_RATES:

        return NON_CVE_RATES[edge_type]

    raise ValueError(
        f"Unknown edge type: {edge_type}"
    )


def evaluate_risks( graph, enumeration_results, time_factor=1.0):

    risk_results = {}

    for key, result in enumeration_results.items():

        evaluated_paths = []

        for path in result["paths"]:

            path_result = calculate_path_risk(
                graph,
                path,
                time_factor=time_factor
            )

            evaluated_paths.append(path_result)

        evaluated_paths.sort(
            key=lambda item: item["risk"],
            reverse=True
        )

        target_risk = calculate_target_risk(
            evaluated_paths
        )

        risk_results[key] = {
            "reachable": result["reachable"],
            "path_count": result["path_count"],
            "computation_time": result["computation_time"],
            "paths": evaluated_paths,
            "target_risk": target_risk
        }

    return risk_results


def rank_all_paths(risk_results):

    ranked_paths = []

    for (scenario_id, goal_id), result in risk_results.items():

        for path_result in result["paths"]:

            ranked_paths.append({
                "scenario": scenario_id,
                "goal": goal_id,
                **path_result
            })

    ranked_paths.sort(
        key=lambda item: item["risk"],
        reverse=True
    )

    for rank, path in enumerate(ranked_paths, start=1):

        path["rank"] = rank

    return ranked_paths
