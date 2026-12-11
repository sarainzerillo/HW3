# HW3 – Automated Threat Modeling

**Security Governance – MSc Cybersecurity**  
Academic Year 2026–2027

## Authors

- **Sara Inzerillo:** Tasks 1, 2 and 3.
- **Claudia Giuseppini:** Tasks 4 and 5.
- Final assessment: shared contribution.

## Project Overview

This project implements an automated threat modeling and risk assessment framework for the fictional ACME Retail Ltd. network described in `network.json`.

The project consists of five main tasks:

1. **System Modeling:** JSON validation, network graph construction, Data Flow Diagrams and reachability analysis.
2. **Threat Elicitation:** automated identification of threats using STRIDE.
3. **Attack Library Mapping:** CVE mapping to CWE, CAPEC and MITRE ATT&CK techniques and tactics.
4. **Attack Graph and Risk Assessment:** CVSS-based privilege modeling, attack path enumeration, risk calculation and sensitivity analysis.
5. **Mitigation Selection:** budget-constrained mitigation optimization using greedy and pruned brute-force approaches, criticality analysis and residual risk assessment.

## Repository Structure

```text
HW3/
├── data/                 # Attack libraries and vulnerability data
├── script/               # Main scripts and supporting modules
├── test/                 # Validation and sanity tests
├── output/               # Generated results and visualizations
├── network.json          # Network configuration
├── dfd_1_automated.py    # Automated Level-1 DFD generation
├── requirements.txt      # Python dependencies
└── README.md
```

## Installation

Python 3 is required.

Install the dependencies from the project root:

```bash
python -m pip install -r requirements.txt
```

An internet connection may be required to retrieve vulnerability information from the NVD API. The supplied datasets and cached CVSS assessments should be retained to ensure reproducibility.

## Running the Project

All commands should be executed from the project root.

### Task 1 – System Modeling

```bash
python script/loader.py
python script/graph_model.py
python dfd_1_automated.py
python script/reachability.py
```

The Level-0 DFD was produced manually.

### Task 2 – Threat Elicitation

```bash
python script/stride.py
```

### Task 3 – Attack Library Mapping

```bash
python script/mapper.py
```

### Task 4 – Attack Graph and Risk Assessment

```bash
python script/ag.py
```

### Task 5 – Mitigation Selection

```bash
python script/mitigate.py
```

## Testing

After the required vulnerability data is available, run:

```bash
python test/test.py
```

The tests cover graph construction, reachability, privilege modeling,
path enumeration, risk calculations, sensitivity analysis,
mitigation application, optimization and criticality analysis.

## Main Results

| Metric | Result |
| --- | ---: |
| Network hosts | 27 |
| Security zones | 7 |
| Distinct CVEs | 22 |
| Vulnerability instances | 24 |
| Identified STRIDE threats | 297 |
| CVE mapping coverage | 27.3% |
| Attack graph nodes | 55 |
| Attack graph edges | 179 |
| Initial feasible attack paths | 30 |
| Initial aggregate risk | 3.440398 |
| Residual aggregate risk | 1.028507 |
| Surviving attack paths | 18 |
| Modeled risk reduction | 70.1% |

Both optimization approaches selected mitigations M01, M03 and M14
under the 30% and 60% budget constraints, with a total implementation
cost of EUR 55,000.

## Outputs

The main project outputs include:

- Data Flow Diagrams and reachability matrix.
- STRIDE threat table.
- Vulnerability mapping table and ATT&CK tactic heatmap.
- Ranked attack paths and target risk assessments.
- Attack graph and top-three attack path visualizations.
- Sensitivity analysis results.
- Mitigation plans and before-and-after comparisons.
- Edge and vulnerability criticality assessments.

