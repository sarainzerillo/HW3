import networkx as nx
import matplotlib.pyplot as plt

from collections import defaultdict
from config import OUTPUT_DIR
from matplotlib.lines import Line2D

def get_highlighted_edges(ranked_paths, limit=3):

    highlighted_edges = defaultdict(set)

    for result in ranked_paths[:limit]:

        rank = result["rank"]

        for edge in result["path"]:

            highlighted_edges[edge].add(rank)

    return highlighted_edges

def build_visual_graph(graph, highlighted_edges):

    visual_graph = nx.DiGraph()

    visual_graph.add_nodes_from(graph.nodes)

    for source, target, key in graph.edges(keys=True):

        if not visual_graph.has_edge(source, target):

            visual_graph.add_edge(
                source,
                target,
                count=0,
                highlighted=False,
                selected_keys={}
            )

        attributes = visual_graph.edges[source, target]

        attributes["count"] += 1

        edge = (source, target, key)

        if edge in highlighted_edges:

            attributes["highlighted"] = True

            attributes["selected_keys"][key] = sorted(
                highlighted_edges[edge]
            )

    return visual_graph

def visualize_attack_graph(graph, ranked_paths):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    highlighted_edges = get_highlighted_edges(
        ranked_paths
    )

    visual_graph = build_visual_graph(
        graph,
        highlighted_edges
    )

    positions, zone_labels = get_zone_layout(graph)

    labels = {
        node: f"{node[0]}\n{node[1]}"
        for node in visual_graph.nodes
    }

    normal_edges = []
    selected_edges = []

    for source, target, attributes in visual_graph.edges(
        data=True
    ):

        if attributes["highlighted"]:

            selected_edges.append((source, target))

        else:

            normal_edges.append((source, target))

    fig, ax = plt.subplots(
    figsize=(max(20, len(zone_labels) * 4), 16)
)

    nx.draw_networkx_nodes(
        visual_graph,
        positions,
        node_size=1000,
        node_color="lightblue",
        ax=ax
    )

    nx.draw_networkx_labels(
        visual_graph,
        positions,
        labels=labels,
        font_size=7,
        ax=ax
    )

    nx.draw_networkx_edges(
        visual_graph,
        positions,
        edgelist=normal_edges,
        edge_color="gray",
        alpha=0.25,
        arrows=True,
        ax=ax
    )

    nx.draw_networkx_edges(
        visual_graph,
        positions,
        edgelist=selected_edges,
        edge_color="red",
        width=2.5,
        arrows=True,
        node_size=1000,
        ax=ax
    )

    for zone, x in zone_labels.items():

        ax.text(
            x,
            0.9,
            zone.upper(),
            fontsize=12,
            fontweight="bold",
            horizontalalignment="center"
        )

    ax.margins(0.10)

    ax.set_title(
        "ACME Retail Attack Graph - Top 3 Risk Paths"
    )

    legend_elements = [

        Line2D(
            [0], [0],
            color="gray",
            lw=1,
            label="Other transitions"
        ),

        Line2D(
            [0], [0],
            color="red",
            lw=2.5,
            label="Top 3 ranked paths"
        )
    ]

    ax.legend(
        handles=legend_elements,
        loc="upper right"
    )

    ax.axis("off")

    filepath = OUTPUT_DIR / "attack_graph.png"

    fig.savefig(
        filepath,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close(fig)

    print(f"Attack graph exported to: {filepath}")


def visualize_top_paths(graph, ranked_paths):

    highlighted_edges = get_highlighted_edges(
        ranked_paths
    )

    if not highlighted_edges:

        print("No paths available for visualization.")

        return

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    selected_graph = graph.edge_subgraph(
        highlighted_edges.keys()
    ).copy()

    visual_graph = build_visual_graph(
        selected_graph,
        highlighted_edges
    )

    positions = nx.spring_layout(
        visual_graph,
        seed=42
    )

    labels = {
        node: f"{node[0]}\n{node[1]}"
        for node in visual_graph.nodes
    }

    edge_labels = {}

    for source, target, attributes in visual_graph.edges(
        data=True
    ):

        descriptions = []

        for key, ranks in attributes["selected_keys"].items():

            rank_labels = ", ".join(
                f"R{rank}" for rank in ranks
            )

            descriptions.append(
                f"Key {key}: {rank_labels}"
            )

        edge_labels[(source, target)] = "\n".join(
            descriptions
        )

    fig, ax = plt.subplots(figsize=(14, 10))

    nx.draw_networkx(
        visual_graph,
        positions,
        labels=labels,
        node_size=2000,
        node_color="lightblue",
        edge_color="red",
        width=2,
        font_size=9,
        arrows=True,
        ax=ax
    )

    nx.draw_networkx_edge_labels(
        visual_graph,
        positions,
        edge_labels=edge_labels,
        font_size=8,
        ax=ax
    )

    ax.set_title("Top 3 Ranked Attack Paths")

    ax.axis("off")

    filepath = OUTPUT_DIR / "top_3_paths.png"

    fig.savefig(
        filepath,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close(fig)

    print(f"Top paths exported to: {filepath}")


def get_zone_layout(graph):

    zones = defaultdict(set)

    for node, attributes in graph.nodes(data=True):

        zone = attributes["zone"]

        host, privilege = node

        zones[zone].add(host)

    ordered_zones = sorted(
        zones,
        key=lambda zone: (
            zone != "internet",
            zone
        )
    )

    positions = {}
    zone_labels = {}

    for column, zone in enumerate(ordered_zones):

        hosts = sorted(zones[zone])

        x = column * 4

        zone_labels[zone] = x

        for row, host in enumerate(hosts):

            y = -row * 1.5

            if (host, "NONE") in graph:

                positions[(host, "NONE")] = (x, y)

            if (host, "USER") in graph:

                positions[(host, "USER")] = (
                    x - 0.8, y
                )

            if (host, "ROOT") in graph:

                positions[(host, "ROOT")] = (
                    x + 0.8, y
                )

    return positions, zone_labels