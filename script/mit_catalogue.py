from collections import Counter

MITIGATION_TYPES = {
    "patch",
    "block_flow",
    "remove_trust",
    "scale_time",
    "fix_misconfig",
    "detect_only"
}

BUDGET_PERCENTAGES = (30, 60)

def load_mitigations(data):



    mitigations = {}

    for mitigation in data["mitigations"]:

        mitigation_id = mitigation["id"]

        if mitigation_id in mitigations:
            raise ValueError(
                f"Duplicate mitigation: {mitigation_id}"
            )

        if mitigation["type"] not in MITIGATION_TYPES:
            raise ValueError(
                f"Unsupported type: {mitigation['type']}"
            )

        cost = mitigation["cost"]

        if type(cost) is not int or cost <= 0:
            raise ValueError(
                f"Invalid cost: {mitigation_id}"
            )

        mitigations[mitigation_id] = mitigation

    return mitigations



def calculate_total_cost(mitigations):

    return sum(
        mitigation["cost"]
        for mitigation in mitigations.values()
    )


def calculate_budgets(total_cost):

    return {
        percentage: total_cost * percentage // 100

        for percentage in BUDGET_PERCENTAGES
    }

def print_mitigation_statistics(mitigations, budgets):

    print("\nMitigation catalogue:")

    print(
        "Number of mitigations:",
        len(mitigations)
    )

    counts = Counter(
        mitigation["type"]
        for mitigation in mitigations.values()
    )

    print("\nMitigation types:")

    for mitigation_type, count in sorted(counts.items()):

        print(f"{mitigation_type}: {count}")

    total_cost = calculate_total_cost(mitigations)

    print(f"\nTotal mitigation cost: EUR {total_cost:,}")

    print("\nAvailable budgets:")

    for percentage, budget in budgets.items():

        print(f"{percentage}%: EUR {budget:,}")


        