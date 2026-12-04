
import json
import os
import math

import networkx as nx
import matplotlib.pyplot as plt

from matplotlib.patches import (
    FancyBboxPatch,
    FancyArrowPatch,
    Rectangle
)


# ======================================================
# 1. LOAD NETWORK
# ======================================================

def load_network(filepath):

    if not os.path.exists(filepath):
        raise FileNotFoundError(
            f"Network file not found: {filepath}"
        )

    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)


# ======================================================
# 2. BUILD DFD GRAPH
# ======================================================

def build_dfd(data):

    network = data["network"]

    G = nx.MultiDiGraph()

    # External entities
    external_entities = {
        "ext-customer": "Customer",
        "ext-partner": "Partner",
        "ext-employee": "Employee"
    }

    for entity_id, name in external_entities.items():

        G.add_node(
            entity_id,
            type="external_entity",
            label=name,
            zone="internet"
        )

    # Host processes and data stores
    for host in network["hosts"]:

        host_id = host["id"]

        G.add_node(
            host_id,
            type="process",
            label=f'{host_id}\n{host["name"]}',
            name=host["name"],
            zone=host["zone"]
        )

        for index, asset in enumerate(
            host.get("data_assets", [])
        ):

            store_id = f"{host_id}::D{index + 1}"

            G.add_node(
                store_id,
                type="data_store",
                label=asset,
                zone=host["zone"],
                host=host_id
            )

            G.add_edge(
                host_id,
                store_id,
                type="stores"
            )

    # Explicit data flows
    for flow in network["data_flows"]:

        G.add_edge(
            flow["src"],
            flow["dst"],
            key=flow["id"],
            type="data_flow",
            flow_id=flow["id"],
            protocol=flow["protocol"],
            data=flow["data"]
        )

    return G


# ======================================================
# 3. DRAW ZONE CONTAINERS
# ======================================================

def draw_zones(ax, zones, zone_positions):

    zone_labels = {
        "internet": "INTERNET (UNTRUSTED)",
        "dmz": "DMZ (UNTRUSTED)",
        "corp-lan": "CORPORATE LAN (TRUSTED)",
        "server-lan": "SERVER LAN (TRUSTED)",
        "db-zone": "DATABASE ZONE (TRUSTED)",
        "dev-lan": "DEVELOPMENT LAN (TRUSTED)",
        "mgmt": "MANAGEMENT ZONE (TRUSTED)"
    }

    for zone in zones:

        zone_id = zone["id"]

        x, y, width, height = zone_positions[zone_id]

        trusted = zone["trusted"]

        boundary_color = (
            "#C0392B" if not trusted else "#287A45"
        )

        face_color = (
            "#FCE4E4" if not trusted else "#E8F4E5"
        )

        boundary = FancyBboxPatch(
            (x, y),
            width,
            height,
            boxstyle="round,pad=0.08",
            linewidth=2,
            edgecolor=boundary_color,
            facecolor=face_color,
            alpha=0.55,
            linestyle="--" if not trusted else "-"
        )

        ax.add_patch(boundary)

        ax.text(
            x + 0.25,
            y + height - 0.25,
            zone_labels[zone_id],
            fontsize=10,
            fontweight="bold",
            verticalalignment="top",
            color=boundary_color
        )


# ======================================================
# 4. CALCULATE NODE POSITIONS
# ======================================================

def calculate_positions(G, zone_positions):

    positions = {}

    host_width = 2.7

    # External entities
    internet_x, internet_y, internet_w, internet_h = (
        zone_positions["internet"]
    )

    external_entities = [
        "ext-customer",
        "ext-partner",
        "ext-employee"
    ]

    external_x_positions = [
        internet_x + 2,
        internet_x + 5.25,
        internet_x + 8.5
    ]

    for entity_id, x in zip(
        external_entities,
        external_x_positions
    ):

        positions[entity_id] = (
            x,
            internet_y + 2.5
        )

    # Hosts grouped by zone
    for zone_id, (x, y, width, height) in zone_positions.items():

        hosts = [
            node
            for node, attributes in G.nodes(data=True)
            if attributes.get("type") == "process"
            and attributes.get("zone") == zone_id
        ]

        # Three columns per zone
        columns = 3

        start_x = x + 1.8
        start_y = y + height - 1.25

        for index, host_id in enumerate(hosts):

            row = index // columns
            col = index % columns

            host_x = start_x + col * 3.3
            host_y = start_y - row * 1.55

            positions[host_id] = (
                host_x,
                host_y
            )

    # Data stores below their corresponding hosts
    for node, attributes in G.nodes(data=True):

        if attributes.get("type") != "data_store":
            continue

        host_id = attributes["host"]

        host_x, host_y = positions[host_id]

        host_assets = [
            n
            for n, a in G.nodes(data=True)
            if a.get("type") == "data_store"
            and a.get("host") == host_id
        ]

        asset_index = host_assets.index(node)

        total_assets = len(host_assets)

        spacing = 1.3

        offset = (
            asset_index - (total_assets - 1) / 2
        ) * spacing

        positions[node] = (
            host_x + offset,
            host_y - 0.48
        )

    return positions


# ======================================================
# 5. DRAW HOST PROCESSES
# ======================================================

def draw_processes(ax, G, positions):

    for node, attributes in G.nodes(data=True):

        if attributes.get("type") != "process":
            continue

        x, y = positions[node]

        process_box = FancyBboxPatch(
            (x - 1.35, y - 0.23),
            2.7,
            0.46,
            boxstyle="round,pad=0.05",
            facecolor="#D6EAF8",
            edgecolor="#2471A3",
            linewidth=1.3,
            zorder=5
        )

        ax.add_patch(process_box)

        ax.text(
            x,
            y,
            attributes["label"],
            ha="center",
            va="center",
            fontsize=7.5,
            fontweight="bold",
            zorder=6
        )


# ======================================================
# 6. DRAW DATA STORES
# ======================================================

def draw_data_stores(ax, G, positions):

    for node, attributes in G.nodes(data=True):

        if attributes.get("type") != "data_store":
            continue

        x, y = positions[node]

        store_box = Rectangle(
            (x - 0.6, y - 0.15),
            1.2,
            0.3,
            facecolor="#E8DAEF",
            edgecolor="#7D3C98",
            linewidth=1,
            zorder=5
        )

        ax.add_patch(store_box)

        ax.text(
            x,
            y,
            attributes["label"],
            ha="center",
            va="center",
            fontsize=5.8,
            zorder=6
        )

        # Connect the data store to its host
        host_id = attributes["host"]

        host_x, host_y = positions[host_id]

        ax.plot(
            [host_x, x],
            [host_y - 0.23, y + 0.15],
            color="#7D3C98",
            linewidth=0.8,
            zorder=3
        )


# ======================================================
# 7. DRAW EXTERNAL ENTITIES
# ======================================================

def draw_external_entities(ax, G, positions):

    for node, attributes in G.nodes(data=True):

        if attributes.get("type") != "external_entity":
            continue

        x, y = positions[node]

        entity_box = Rectangle(
            (x - 0.65, y - 0.25),
            1.3,
            0.5,
            facecolor="#FCF3CF",
            edgecolor="#B7950B",
            linewidth=1.5,
            zorder=5
        )

        ax.add_patch(entity_box)

        ax.text(
            x,
            y,
            attributes["label"],
            ha="center",
            va="center",
            fontsize=8,
            fontweight="bold",
            zorder=6
        )


# ======================================================
# 8. DRAW DATA FLOWS
# ======================================================

def draw_flows(ax, G, positions):

    flow_edges = [
        (source, destination, key, attributes)
        for source, destination, key, attributes
        in G.edges(keys=True, data=True)
        if attributes.get("type") == "data_flow"
    ]

    flow_edges.sort(
        key=lambda edge: edge[3]["flow_id"]
    )

    for index, (source, destination, key, attributes) in enumerate(
        flow_edges
    ):

        if source not in positions or destination not in positions:
            continue

        source_pos = positions[source]
        destination_pos = positions[destination]

        # Alternate curvature to separate nearby flows
        curvature = ((index % 3) - 1) * 0.16

        arrow = FancyArrowPatch(
            source_pos,
            destination_pos,
            arrowstyle="-|>",
            mutation_scale=13,
            connectionstyle=f"arc3,rad={curvature}",
            color="#34495E",
            linewidth=1.4,
            shrinkA=18,
            shrinkB=18,
            zorder=2
        )

        ax.add_patch(arrow)

        # Place the flow ID near the middle of the arrow
        dx = destination_pos[0] - source_pos[0]
        dy = destination_pos[1] - source_pos[1]

        length = math.sqrt(dx ** 2 + dy ** 2)

        if length == 0:
            continue

        perpendicular_x = -dy / length
        perpendicular_y = dx / length

        midpoint_x = (
            source_pos[0] + destination_pos[0]
        ) / 2

        midpoint_y = (
            source_pos[1] + destination_pos[1]
        ) / 2

        offset = 0.25 + (index % 2) * 0.15

        label_x = midpoint_x + perpendicular_x * offset
        label_y = midpoint_y + perpendicular_y * offset

        ax.text(
            label_x,
            label_y,
            attributes["flow_id"],
            fontsize=7,
            fontweight="bold",
            ha="center",
            va="center",
            bbox=dict(
                boxstyle="round,pad=0.2",
                facecolor="white",
                edgecolor="#85929E",
                alpha=0.95
            ),
            zorder=7
        )


# ======================================================
# 9. DRAW FLOW LEGEND
# ======================================================

def draw_flow_legend(ax, data):

    network = data["network"]

    host_names = {
        host["id"]: host["name"]
        for host in network["hosts"]
    }

    entity_names = {
        "ext-customer": "Customer",
        "ext-partner": "Partner",
        "ext-employee": "Employee"
    }

    names = {
        **host_names,
        **entity_names
    }

    ax.text(
        0.7,
        8.0,
        "DATA FLOWS",
        fontsize=12,
        fontweight="bold"
    )

    flows = sorted(
        network["data_flows"],
        key=lambda flow: flow["id"]
    )

    for index, flow in enumerate(flows):

        column = index // 5
        row = index % 5

        x = 0.7 + column * 16.5
        y = 7.3 - row * 1.25

        source_name = names.get(
            flow["src"],
            flow["src"]
        )

        destination_name = names.get(
            flow["dst"],
            flow["dst"]
        )

        description = (
            f'{flow["id"]}  |  '
            f'{source_name} -> {destination_name}  |  '
            f'{flow["data"]}  |  '
            f'{flow["protocol"]}'
        )

        ax.text(
            x,
            y,
            description,
            fontsize=8.5,
            va="center",
            bbox=dict(
                boxstyle="round,pad=0.3",
                facecolor="#F4F6F7",
                edgecolor="#D5D8DC"
            )
        )


# ======================================================
# 10. GENERATE LEVEL-1 DFD
# ======================================================

def draw_dfd(G, data, output_file):

    network = data["network"]

    fig, ax = plt.subplots(figsize=(34, 29))

    ax.set_xlim(0, 34)
    ax.set_ylim(0, 29.5)

    ax.axis("off")

    # Zone positions: x, y, width, height
    zone_positions = {

        "internet": (0.5, 22, 10.5, 5.2),

        "dmz": (11.8, 22, 10.5, 5.2),

        "server-lan": (23.1, 22, 10.5, 5.2),

        "corp-lan": (0.5, 16, 10.5, 5.2),

        "db-zone": (11.8, 16, 10.5, 5.2),

        "dev-lan": (23.1, 16, 10.5, 5.2),

        "mgmt": (11.8, 10, 10.5, 5.2)
    }

    # Title
    ax.text(
        17,
        28.5,
        "LEVEL-1 DATA FLOW DIAGRAM",
        fontsize=20,
        fontweight="bold",
        ha="center"
    )

    # Draw components
    draw_zones(
        ax,
        network["zones"],
        zone_positions
    )

    positions = calculate_positions(
        G,
        zone_positions
    )

    # Arrows first, so nodes remain visible
    draw_flows(
        ax,
        G,
        positions
    )

    draw_data_stores(
        ax,
        G,
        positions
    )

    draw_processes(
        ax,
        G,
        positions
    )

    draw_external_entities(
        ax,
        G,
        positions
    )

    # Flow descriptions below the diagram
    draw_flow_legend(
        ax,
        data
    )

    # General legend
    ax.text(
        0.7,
        0.35,
        "Processes: Blue  |  Data stores: Purple  |  "
        "External entities: Yellow  |  "
        "Untrusted boundaries: Red dashed  |  "
        "Trusted boundaries: Green",
        fontsize=9
    )

    plt.savefig(
        output_file,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close(fig)


# ======================================================
# 11. MAIN
# ======================================================

def main():

    data = load_network("./network.json")

    G = build_dfd(data)

    draw_dfd(
        G,
        data,
        "./dfd_level1.png"
    )

    process_count = sum(
        1 for _, a in G.nodes(data=True)
        if a["type"] == "process"
    )

    store_count = sum(
        1 for _, a in G.nodes(data=True)
        if a["type"] == "data_store"
    )

    entity_count = sum(
        1 for _, a in G.nodes(data=True)
        if a["type"] == "external_entity"
    )

    flow_count = sum(
        1 for _, _, _, a in G.edges(keys=True, data=True)
        if a.get("type") == "data_flow"
    )

    print("Level-1 DFD successfully generated")
    print(f"Processes: {process_count}")
    print(f"Data stores: {store_count}")
    print(f"External entities: {entity_count}")
    print(f"Data flows: {flow_count}")


if __name__ == "__main__":
    main()
