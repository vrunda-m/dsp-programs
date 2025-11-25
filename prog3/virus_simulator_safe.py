"""
Safe Virus Simulator (educational)
- Simulates infection spread over a network graph (nodes = machines)
- Models simple infection rules and detection heuristics
- Allows defender actions: scan, isolate, patch
- Visualizes network, time-series, and logs
- Harmless: no real files / code execution, all state is in-memory simulation
"""

import streamlit as st
import networkx as nx
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from datetime import datetime

st.set_page_config(page_title="Safe Virus Simulator", layout="wide", page_icon="🧪")

# ---------------------------
# Utility & Simulation Logic
# ---------------------------
STATE_SUSCEPTIBLE = "S"
STATE_INFECTED = "I"
STATE_DETECTED = "D"
STATE_PATCHED = "P"
STATE_ISOLATED = "X"

def create_network(n_nodes, connectivity, topology="erdos_renyi", seed=42):
    np.random.seed(seed)
    if topology == "erdos_renyi":
        G = nx.erdos_renyi_graph(n=n_nodes, p=connectivity, seed=seed)
    elif topology == "barabasi_albert":
        m = max(1, int(connectivity * n_nodes))  # edges to attach
        G = nx.barabasi_albert_graph(n=n_nodes, m=m if m < n_nodes else 1, seed=seed)
    else:
        G = nx.erdos_renyi_graph(n=n_nodes, p=connectivity, seed=seed)
    # Ensure connectivity: add isolated nodes as self (graph may be disconnected — that's fine)
    return G

def initialize_states(G, initial_infected):
    states = {n: STATE_SUSCEPTIBLE for n in G.nodes()}
    infected_nodes = list(np.random.choice(list(G.nodes()), size=min(initial_infected, len(G)), replace=False))
    for n in infected_nodes:
        states[n] = STATE_INFECTED
    return states

def step_simulation(G, states, params, event_log, seed=None):
    """Perform one simulation timestep and return updated states and event log additions."""
    if seed is not None:
        np.random.seed(seed)
    new_states = states.copy()
    # infection spread
    for node in G.nodes():
        if states[node] == STATE_SUSCEPTIBLE:
            # check infected neighbors
            neighbors = list(G.neighbors(node))
            infected_neighbors = sum(1 for nb in neighbors if states.get(nb) == STATE_INFECTED)
            if infected_neighbors > 0:
                # probability increases with number of infected neighbors
                prob = 1 - (1 - params["infection_prob"]) ** infected_neighbors
                if np.random.rand() < prob:
                    new_states[node] = STATE_INFECTED
                    event_log.append((datetime.now(), f"Node {node} became INFECTED (neighbors={infected_neighbors})"))
    # natural detection (heuristic)
    for node in G.nodes():
        if states[node] == STATE_INFECTED:
            if np.random.rand() < params["auto_detect_prob"]:
                new_states[node] = STATE_DETECTED
                event_log.append((datetime.now(), f"Node {node} auto-DETECTED by heuristics"))
    # recovery/patch via scheduled patching (probabilistic)
    for node in G.nodes():
        if states[node] == STATE_DETECTED:
            if np.random.rand() < params["patch_prob"]:
                new_states[node] = STATE_PATCHED
                event_log.append((datetime.now(), f"Node {node} PATCHED after detection"))
    return new_states, event_log

def apply_scan_action(G, states, scan_list, event_log, detection_boost=0.6):
    """Simulate scanning specific nodes (increases chance to detect infected)."""
    for node in scan_list:
        if states.get(node) == STATE_INFECTED:
            if np.random.rand() < detection_boost:
                states[node] = STATE_DETECTED
                event_log.append((datetime.now(), f"Node {node} detected by SCAN"))
        elif states.get(node) == STATE_SUSCEPTIBLE:
            event_log.append((datetime.now(), f"Node {node} scanned (clean)"))
    return states, event_log

def apply_isolate(nodes_to_isolate, states, event_log):
    for node in nodes_to_isolate:
        if states.get(node) != STATE_ISOLATED:
            states[node] = STATE_ISOLATED
            event_log.append((datetime.now(), f"Node {node} ISOLATED by defender"))
    return states, event_log

def apply_patch(nodes_to_patch, states, event_log):
    for node in nodes_to_patch:
        if states.get(node) in (STATE_SUSCEPTIBLE, STATE_DETECTED, STATE_INFECTED):
            states[node] = STATE_PATCHED
            event_log.append((datetime.now(), f"Node {node} PATCHED by defender"))
    return states, event_log

# ---------------------------
# Streamlit UI
# ---------------------------
st.title("🧪 Safe Virus Simulator — Educational & Non-malicious")
st.markdown("""
This simulator models how a simple malware-like infection might spread across a network and how defenders can detect & mitigate it.
**Safety note:** This app only simulates states in memory — it performs no real network, file, or process actions.
""")

# Sidebar controls
with st.sidebar:
    st.header("Simulation Controls")
    n_nodes = st.slider("Number of nodes (machines)", 5, 200, 30)
    topology = st.selectbox("Topology", ["erdos_renyi", "barabasi_albert"])
    connectivity = st.slider("Connectivity / density (p or factor)", 0.01, 0.5, 0.08, step=0.01)
    initial_infected = st.slider("Initial infected machines", 1, max(1, n_nodes//5), max(1, n_nodes//15))
    infection_prob = st.slider("Base infection probability per neighbor", 0.01, 0.9, 0.2, step=0.01)
    auto_detect_prob = st.slider("Auto-detection probability per timestep", 0.0, 0.5, 0.05, step=0.01)
    patch_prob = st.slider("Auto-patch probability after detection", 0.0, 0.9, 0.4, step=0.01)
    steps_to_run = st.number_input("Timesteps to run per 'Run' action", min_value=1, max_value=200, value=5)
    seed = st.number_input("Random seed (for reproducibility)", value=42, step=1)
    st.markdown("---")
    st.header("Defender Actions")
    scan_nodes_text = st.text_input("Scan nodes (comma list e.g., 1,2,3)", "")
    isolate_nodes_text = st.text_input("Isolate nodes (comma list)", "")
    patch_nodes_text = st.text_input("Manual patch nodes (comma list)", "")
    st.markdown("---")
    st.write("Use **Step** to advance one timestep, or **Run** to advance N steps.")

# initialize session state
if "G" not in st.session_state:
    st.session_state.G = create_network(n_nodes, connectivity, topology, seed)
    st.session_state.states = initialize_states(st.session_state.G, initial_infected)
    st.session_state.time = 0
    st.session_state.event_log = []
    st.session_state.history = []  # record counts per timestep

# Recreate network if user changed topology/size (reset simulation)
if (len(st.session_state.G.nodes()) != n_nodes) or (st.session_state.G.number_of_edges() == 0 and n_nodes>1 and connectivity>0.0):
    st.session_state.G = create_network(n_nodes, connectivity, topology, seed)
    st.session_state.states = initialize_states(st.session_state.G, initial_infected)
    st.session_state.time = 0
    st.session_state.event_log = []
    st.session_state.history = []

params = {
    "infection_prob": infection_prob,
    "auto_detect_prob": auto_detect_prob,
    "patch_prob": patch_prob
}

# Action buttons
col1, col2, col3, col4 = st.columns([1,1,1,1])
with col1:
    if st.button("Step"):
        st.session_state.states, st.session_state.event_log = step_simulation(
            st.session_state.G, st.session_state.states, params, st.session_state.event_log, seed=None)
        st.session_state.time += 1
with col2:
    if st.button("Run"):
        for _ in range(int(steps_to_run)):
            st.session_state.states, st.session_state.event_log = step_simulation(
                st.session_state.G, st.session_state.states, params, st.session_state.event_log, seed=None)
            st.session_state.time += 1
with col3:
    if st.button("Reset"):
        st.session_state.G = create_network(n_nodes, connectivity, topology, seed)
        st.session_state.states = initialize_states(st.session_state.G, initial_infected)
        st.session_state.time = 0
        st.session_state.event_log = []
        st.session_state.history = []
with col4:
    if st.button("Apply Defender Actions"):
        # parse node lists
        def parse_list(txt):
            if not txt.strip():
                return []
            nums = []
            for part in txt.split(","):
                try:
                    nums.append(int(part.strip()))
                except:
                    pass
            return [n for n in nums if n in st.session_state.G.nodes()]
        scan_list = parse_list(scan_nodes_text)
        isolate_list = parse_list(isolate_nodes_text)
        patch_list = parse_list(patch_nodes_text)
        # apply actions
        st.session_state.states, st.session_state.event_log = apply_scan_action(
            st.session_state.G, st.session_state.states, scan_list, st.session_state.event_log, detection_boost=0.8)
        st.session_state.states, st.session_state.event_log = apply_isolate(isolate_list, st.session_state.states, st.session_state.event_log)
        st.session_state.states, st.session_state.event_log = apply_patch(patch_list, st.session_state.states, st.session_state.event_log)

# ---------------------------
# Visualization
# ---------------------------
# Compute counts
counts = pd.Series(list(st.session_state.states.values())).value_counts().to_dict()
S = counts.get(STATE_SUSCEPTIBLE, 0)
I = counts.get(STATE_INFECTED, 0)
D = counts.get(STATE_DETECTED, 0)
P = counts.get(STATE_PATCHED, 0)
X = counts.get(STATE_ISOLATED, 0)
current = {"time": st.session_state.time, "S": S, "I": I, "D": D, "P": P, "X": X}
st.session_state.history.append(current)

# Layout: network + metrics + logs
left, right = st.columns([2,1])

with left:
    st.subheader("Network View")
    fig, ax = plt.subplots(figsize=(7,5))
    pos = nx.spring_layout(st.session_state.G, seed=seed)
    color_map = []
    for node in st.session_state.G.nodes():
        s = st.session_state.states.get(node, STATE_SUSCEPTIBLE)
        if s == STATE_SUSCEPTIBLE:
            color_map.append("#8FB9A8")  # greenish
        elif s == STATE_INFECTED:
            color_map.append("#D9534F")  # red
        elif s == STATE_DETECTED:
            color_map.append("#F0AD4E")  # orange
        elif s == STATE_PATCHED:
            color_map.append("#5BC0DE")  # blue
        elif s == STATE_ISOLATED:
            color_map.append("#6C757D")  # grey
        else:
            color_map.append("#CCCCCC")
    nx.draw_networkx(st.session_state.G, pos=pos, node_color=color_map, with_labels=True, node_size=300, ax=ax)
    ax.set_axis_off()
    st.pyplot(fig)

with right:
    st.subheader("Metrics")
    st.metric("Time step", st.session_state.time)
    st.metric("Susceptible (S)", S)
    st.metric("Infected (I)", I, delta=None)
    st.metric("Detected (D)", D)
    st.metric("Patched (P)", P)
    st.metric("Isolated (X)", X)

# Time series chart
hist_df = pd.DataFrame(st.session_state.history).fillna(0).astype(int)
hist_df = hist_df.drop_duplicates().reset_index(drop=True)
st.subheader("Infection Over Time")
if len(hist_df) > 0:
    st.line_chart(hist_df.set_index("time")[["S","I","D","P","X"]])

# Event log
st.subheader("Event Log (most recent first)")
log_df = pd.DataFrame(st.session_state.event_log, columns=["timestamp","event"])
if not log_df.empty:
    log_df = log_df.sort_values("timestamp", ascending=False).reset_index(drop=True)
    st.table(log_df.head(40))
else:
    st.info("No events yet — step the simulation or apply defender actions.")

# Explanation / learning tips
st.markdown("---")
st.subheader("Learning Tips & What this models")
st.markdown("""
- **Infection model**: simple probabilistic spread from infected neighbors, tuned by *infection probability*.
- **Auto-detection**: models heuristics/endpoint detection that occasionally finds infections.
- **Patch**: represents successful remediation or immunization.
- **Isolate**: removes a node from the network (simulated) to stop spread.
\n
Use the sliders to explore how fast infections spread in dense vs sparse networks, or how scanning and patching affect outbreaks.
""")
