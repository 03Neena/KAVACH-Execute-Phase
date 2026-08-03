# KAVACH — Knowledge Driven Approach for Vulnerability to Countermeasure Action and Countermeasure Handling

> Execute Phase Implementation of the MAPE-K Self-Adaptive Security Framework

&nbsp;

| | |
|---|---|
| **Author** | Neena Tom |
| **Degree** | Master of Cyber Security |
| **University** | University of Adelaide |
| **Supervisor** | Dr Hussain Ahmad |
| **Project** | Research Project Part B |
| **Year** | 2026 |

---

## What Is KAVACH?

Modern organisations face a growing challenge in cybersecurity — not just detecting software vulnerabilities, but deciding what to actually do about them. The National Vulnerability Database currently contains over 250,000 CVE records, and this number grows every year as software supply chains expand and attack surfaces multiply. Yet despite the wide availability of automated scanners and severity scores, security teams routinely miss remediation deadlines even for vulnerabilities rated critical or high.

The problem is not a shortage of vulnerability data. It is the structural absence of automation at the decision point — the step where a team must determine which specific countermeasure to apply, whether that countermeasure is actually feasible in their deployment environment, and in what priority order to act.

KAVACH addresses this gap by implementing the **Execute phase** of the MAPE-K autonomic computing framework as a fully automated six-phase pipeline. While the Monitor phase detects vulnerabilities, Analyse scores them with CVSS, and Plan orders the remediation queue, KAVACH's Execute phase translates the prioritised queue into specific, context-aware, ranked countermeasure recommendations — delivered as a structured remediation report to both the security analyst and the MAPE-K Knowledge Base.

The pipeline was evaluated against three real-world benchmark microservice applications and met all five predefined evaluation targets across all three scenarios.

---

## Position Within MAPE-K

```
Monitor  →  Analyse  →  Plan  →  Execute (KAVACH)
                                      ↓
                               Knowledge Base
```

KAVACH sits at the end of the MAPE-K loop as the Execute phase. It receives a prioritised CVE list from the Plan phase and outputs a structured remediation report. All four phases share a common Knowledge Base that stores CVE history, past countermeasure decisions, the system profile, and advisory data.

The reason the Execute phase has received the least research attention compared to Monitor, Analyse, and Plan is that it is operationally the hardest to automate — it requires not just data but judgment about feasibility, context, and priority. KAVACH is designed to fill that gap.

---

## Pipeline Architecture

The KAVACH pipeline runs in seven steps. Phase 0 runs in Kali Linux for source code analysis. Phases 1 through 6 run in Python and produce the final remediation report.

```
┌─────────────────────────────────────────────────────────────┐
│  INPUT: GitHub Benchmark Repository                          │
│  Online Boutique / TeaStore / Train Ticket                   │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 0 — Source Code Scanning  [Kali Linux]                │
│                                                              │
│  Tool 1: Bandit — Python static analysis                     │
│  Tool 2: Custom dependency parser                            │
│    • package.json  → npm packages                            │
│    • requirements.txt → pip packages                         │
│    • go.mod → Go modules                                     │
│    • pom.xml → Maven dependencies                            │
│    • Dockerfile → base images                                │
│  Tool 3: Shell script pattern analysis                       │
│    • CWE-78  command injection via eval                      │
│    • CWE-319 cleartext HTTP transmission                     │
│    • CWE-798 hardcoded credentials                           │
│    • CWE-732 overly permissive file permissions              │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 1 — CVE Extraction and NVD Enrichment                 │
│                                                              │
│  • Map scanner findings to real CVEs via NVD API v2          │
│  • Normalise all records to unified CVE schema               │
│  • Deduplicate by CVE identifier (NVD preferred over GHSA)   │
│  • Retain shell findings with synthetic CWE-typed IDs        │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 2 — CVE-to-CWE Mapping  [D4.1 / D4.2]                │
│                                                              │
│  • D4.1 (primary): NVD API weaknesses field                  │
│  • D4.2 (fallback): Keyword lookup table for generic tags    │
│    Covers 22 weakness patterns including CWE-89, CWE-79,     │
│    CWE-22, CWE-287, CWE-400, CWE-120, and more              │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 3 — Countermeasure Retrieval  [A1 / A2 / A3]          │
│                                                              │
│  • Source A: MITRE CWE XML v4.20 Potential Mitigations       │
│    Organised by development phase (Architecture, Impl, Op)   │
│  • Source B: Manually constructed CIS Controls v8 table      │
│    153 safeguards mapped to target CWE types at IG1 level    │
│  • Union of both sources = candidate countermeasure set      │
│    Broader coverage than either source alone                  │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 4 — Context-Aware Filtering  [B2.1 / B3.1]            │
│                                                              │
│  • Load system profile (deployment type, WAF, IDS, ownership)│
│  • Apply deterministic IF-THEN rules:                        │
│    B2.1: cloud deployment → remove physical controls         │
│    B3.1: no WAF → remove WAF-dependent countermeasures       │
│    B3.2: no IDS → remove IDS-dependent countermeasures       │
│  • Output: kept list + filtered list with stated reasons     │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 5 — Multi-Criteria Ranking  [B1.1]                    │
│                                                              │
│  Weighted composite score:                                   │
│  S = 0.5 × E  +  0.3 × C  +  0.2 × D                        │
│                                                              │
│  E = Effectiveness  (MITRE mitigation label)                 │
│  C = Cost           (CIS Implementation Group tier)          │
│  D = Deployment time (MITRE development phase label)         │
│                                                              │
│  Highest scoring = primary recommendation                    │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  Phase 6 — Remediation Report Generation  [D1 / D2]          │
│                                                              │
│  Per-CVE report contains:                                    │
│  • CVE identifier and CVSS severity                          │
│  • Resolved CWE with MITRE name                              │
│  • Primary recommendation with source citation               │
│  • Ranked list of alternatives with composite scores         │
│  • Excluded countermeasures with stated filter reasons       │
│                                                              │
│  Delivered as:                                               │
│  • JSON payload → MAPE-K Knowledge Base                      │
│  • Human-readable document → Security analyst                │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  OUTPUT: Structured Remediation Report                       │
│  Security Analyst + MAPE-K Knowledge Base                    │
└─────────────────────────────────────────────────────────────┘
```

---

## Evaluation Results

Three benchmark microservice applications were evaluated using five predefined quantitative metrics. All thresholds were set before running any experiments, derived from existing literature. All five targets were met across all three scenarios.

### Cross-Scenario Results

| Metric | Target | S1: Online Boutique | S2: TeaStore | S3: Train Ticket |
|--------|:------:|--------------------:|-------------:|-----------------:|
| CVEs processed | — | 63 | 50 | 57 |
| KV-1: CWE Mapping F1 | ≥ 0.80 | **0.9672** | **0.9796** | **0.9821** |
| KV-2: Coverage Rate | ≥ 90% | **93.7%** | **96.0%** | **96.5%** |
| KV-3: Filter Relevance | ≥ 85% | **100.0%** | **100.0%** | **100.0%** |
| KV-4: NDCG@5 Ranking | ≥ 0.75 | **0.9891** | **0.9922** | **0.9891** |
| KV-5: Mean Time/CVE | ≤ 5 sec | **0.0001s** | **0.000018s** | **0.000016s** |
| Total countermeasures | — | 202 | 137 | 162 |

**All five targets met in all three scenarios. 15 out of 15.**

### What the Results Mean

**KV-1 improving across scenarios** (0.9672 → 0.9821) shows that the D4.1 direct NVD lookup is consistently reliable regardless of whether the technology stack is Go-based or Java-based.

**KV-2 improving with Java stacks** (93.7% → 96.5%) reflects that Spring Framework and Log4j vulnerabilities are extremely well documented in both MITRE CWE and CIS Controls, giving the dual-source retrieval more to work with.

**KV-3 achieving 100% across all three scenarios** is the most important result. Both baseline conditions score 0% on this metric because they apply no context filtering at all. The gap between KAVACH and the baselines on KV-3 directly validates the core research claim that deployment context awareness makes a significant practical difference.

**KV-5 staying well under 1 millisecond** across all scenarios confirms that the pipeline is fast enough for real-time integration into an operational MAPE-K control loop.

---

## Evaluation Metric Justification

Each threshold was set from existing literature before running any experiments. This prevents post-hoc threshold selection and makes the evaluation academically defensible.

| Metric | Target | Source Paper | Logic |
|--------|--------|-------------|-------|
| KV-1 F1 | ≥ 0.80 | Kota et al. 2024 (F1=0.735) | Must exceed the weakest prior result to represent deployable accuracy |
| KV-2 Coverage | ≥ 90% | Tamjidi & Shameli-Sendi 2023 | Dual-source union should cover the vast majority of well-documented CWE types |
| KV-3 Filter | ≥ 85% | Ahmadi Mehri et al. 2022 | Minimum precision at which automation saves analyst time vs checking manually |
| KV-4 NDCG@5 | ≥ 0.75 | Chowdhary et al. 2024 | Lower bound of their 0.75-0.85 range using the same metric |
| KV-5 Speed | ≤ 5 sec | Riegler et al. 2023, Kephart & Chess 2003 | MAPE-K Execute must complete within seconds for autonomic loop responsiveness |

---

## Benchmark Scenarios

| Scenario | Application | Technology | Deployment | Files Scanned | Packages | Shell Findings | CVEs |
|----------|------------|-----------|-----------|:-------------:|:--------:|:--------------:|:----:|
| 1 | Online Boutique | Go, Python, Node.js, Java | Cloud — GCP Kubernetes | 38 | 417 | 13 | 63 |
| 2 | TeaStore | Java Spring Boot, Maven | On-premise | 30 | 89 | 2 | 50 |
| 3 | Train Ticket | Java microservices 40+ services | On-premise | 245 | 1,173 | 6 | 57 |

Source repositories:
- Online Boutique: https://github.com/GoogleCloudPlatform/microservices-demo
- TeaStore: https://github.com/DescartesResearch/TeaStore
- Train Ticket: https://github.com/FudanSELab/train-ticket

---

## How Countermeasure Selection Works

This is one of the most important design decisions in KAVACH and a question that comes up frequently. The selection is not arbitrary — it follows a principled three-step process grounded in authoritative sources.

**Step 1 — CWE Resolution (Phase 2)**

Every CVE must first be resolved to its CWE weakness type before any countermeasure can be retrieved. This is because MITRE and CIS are both organised by weakness type, not by individual CVE. Without knowing the CWE, the pipeline cannot look up countermeasures. The NVD API weaknesses field is consulted first. For the approximately 13% of records that carry generic tags, a keyword fallback table covering 22 common weakness patterns is applied.

**Step 2 — Dual-Source Retrieval (Phase 3)**

The resolved CWE becomes the lookup key for two independent authoritative sources. MITRE CWE XML provides Potential Mitigations structured by development phase — what to fix at the architecture level, at the implementation level, and at the operational level. The CIS Controls v8 alignment table provides implementation-level safeguards at the IG1 maturity baseline. Using both sources is deliberate: Tamjidi and Shameli-Sendi 2023 showed that no single source covers all countermeasures for a given CWE, and the union of MITRE and CIS achieves materially broader coverage than either alone.

**Step 3 — Weighted Ranking (Phase 5)**

After context filtering removes non-applicable options, the remaining countermeasures are scored:

```
S = 0.5 × E  +  0.3 × C  +  0.2 × D
```

Effectiveness gets the highest weight because reducing actual risk is the primary goal. A countermeasure that is highly effective but requires some investment is ranked above one that is cheap but only moderately effective. Cost and deployment time are included because a theoretically perfect countermeasure that takes six months to implement is less useful than a good one that can be deployed this week. The primary recommendation is simply the highest-scoring countermeasure after this calculation.

---

## Context-Aware Filtering Rules

The system profile captures the deployment environment before filtering begins. The IF-THEN rules then deterministically remove countermeasures that are not applicable:

| Rule | Trigger Condition | Action Taken | Rationale |
|------|-------------------|-------------|-----------|
| B2.1 | Deployment type is cloud | Remove countermeasures containing physical infrastructure keywords | Physical server controls are architecturally impossible in cloud environments |
| B3.1 | WAF not available | Remove WAF-dependent countermeasures | Cannot implement WAF rules without a WAF |
| B3.2 | IDS not available | Remove IDS-dependent countermeasures | Cannot configure IDS without an IDS |
| B4.1 | IoT environment | Remove high-overhead cryptographic countermeasures | Memory and power constraints on IoT devices make standard crypto impractical |

Every filtered countermeasure is retained in the output with the specific rule that triggered its removal, providing full audit transparency for the security analyst.

---

## Repository Structure

```
KAVACH-Execute-Phase/
│
├── README.md                           ← This file
├── requirements.txt                    ← Python dependencies
├── KAVACH_SLR.xlsx                     ← SLR data extraction for 45 papers
│
├── phase0/
│   ├── dependency_parser.py            ← Online Boutique dependency scanner
│   ├── teastore_parser.py              ← TeaStore dependency scanner
│   └── trainticket_parser.py          ← Train Ticket dependency scanner
│
├── pipeline/
│   └── kavach_pipeline.py              ← Complete Phases 2-6 pipeline
│
└── results/
    └── cross_scenario_comparison.json  ← All three scenario KV results
```

---

## How to Run

### Prerequisites

```bash
pip install requests pandas python-dotenv bandit
```

### Step 1 — Clone a benchmark repository in Kali Linux

```bash
# Online Boutique
git clone https://github.com/GoogleCloudPlatform/microservices-demo.git

# TeaStore
git clone https://github.com/DescartesResearch/TeaStore.git

# Train Ticket
git clone https://github.com/FudanSELab/train-ticket.git
```

### Step 2 — Run Phase 0 source code scanning

```bash
# Run dependency parser for your chosen scenario
python3 phase0/dependency_parser.py

# Run Bandit static analysis on Python files
bandit -r microservices-demo/ -f json -o bandit_results.json --severity-level medium
```

### Step 3 — Set up your NVD API key

Register for a free key at https://nvd.nist.gov/developers/request-an-api-key

```bash
echo "NVD_API_KEY=your_api_key_here" > .env
```

### Step 4 — Run the full pipeline

```bash
# Scenario 1 — Online Boutique
python3 pipeline/kavach_pipeline.py --scenario online_boutique

# Scenario 2 — TeaStore
python3 pipeline/kavach_pipeline.py --scenario teastore

# Scenario 3 — Train Ticket
python3 pipeline/kavach_pipeline.py --scenario train_ticket
```

Results are saved to the `results/` directory for each scenario.

---

## Tools and Environment

| Tool | Version | Role in Pipeline |
|------|---------|-----------------|
| Kali Linux | 2024.4 | Phase 0 scanning environment |
| Bandit | 1.7.10 | Python static code analysis |
| Python | 3.13.5 | Phases 1-6 pipeline execution |
| NVD REST API | v2.0 | Phase 1 CVE enrichment |
| MITRE CWE XML | v4.20 | Phase 3 countermeasure retrieval |
| CIS Controls | v8 | Phase 3 safeguard alignment table |
| Google Colab | — | NVD API execution (Kali SSL workaround) |
| Git | 2.50.1 | Version control |

**Note on the hybrid environment:** Source code scanning (Phase 0) was conducted entirely in Kali Linux as intended. NVD API enrichment was conducted in Google Colab because the Kali VM network configuration blocks outbound TLS connections to external HTTPS services. This is a network infrastructure limitation in the VM environment, not a software limitation. The pipeline code is fully portable and produces identical results in either environment.

---

## Systematic Literature Review

The SLR followed the guidelines of Kitchenham and Charters 2007 and searched two publisher-native databases:

| Database | Papers Retrieved |
|----------|:--------------:|
| IEEE Xplore | 89 |
| SpringerLink | 144 |
| **Total retrieved** | **233** |
| After four-stage screening | **45 primary studies** |

The 45 papers produced three four-level hierarchical taxonomies:
- **RQ1** (34 papers) — countermeasure retrieval and selection approaches
- **RQ2** (18 papers) — context-aware filtering and adaptation mechanisms
- **RQ3** (26 papers) — multi-criteria prioritisation and ranking methods

The full data extraction sheet covering all 45 papers is available in `KAVACH_SLR.xlsx`.

---

## Key References

1. Kephart, J.O. and Chess, D.M. (2003). The vision of autonomic computing. *IEEE Computer*, 36(1), pp.41-50.
2. Tamjidi, S. and Shameli-Sendi, A. (2023). Intelligence in security countermeasures selection. *Journal of Computer Virology and Hacking Techniques*, 19, pp.137-148.
3. Ahmadi Mehri, V., Arlos, P. and Casalicchio, E. (2022). Automated context aware vulnerability risk management. *Electronics*, 11(21), 3580.
4. Chowdhary, M. et al. (2024). A relevance model for threat-centric ranking of cybersecurity vulnerabilities. arXiv:2406.05933.
5. Riegler, M., Sametinger, J. and Vierhauser, M. (2023). A distributed MAPE-K framework for self-protective IoT. *Proceedings of IEEE/ACM SEAMS*, pp.202-208.
6. Kota, K., Manjunatha, A. and Vivek, S. (2024). CWE prediction using CVE description. *Procedia Computer Science*, 235, pp.1167-1178.
7. Kitchenham, B. and Charters, S. (2007). Guidelines for performing systematic literature reviews in software engineering. Keele University, Technical Report EBSE-2007-01.
8. MITRE Corporation (2024). Common Weakness Enumeration (CWE). Available at: https://cwe.mitre.org
9. Center for Internet Security (2021). CIS Controls Version 8. Available at: https://www.cisecurity.org/controls/v8
10. National Institute of Standards and Technology (2024). National Vulnerability Database. Available at: https://nvd.nist.gov

---

## Academic Integrity

This repository contains the implementation submitted as part of the Master of Cyber Security Research Project Part B at the University of Adelaide. All code, pipeline design, data collection, and results are original work by Neena Tom under the supervision of Dr Hussain Ahmad.

---

*KAVACH — closing the gap between knowing what is vulnerable and knowing exactly what to do about it.*
---

## Complete Beginner Guide — How to Run KAVACH Step by Step

If you are not familiar with Python or programming, follow these steps exactly.

### What You Need Before Starting

- A computer with internet access
- Python installed — download free from https://www.python.org/downloads/ and choose version 3.9 or higher
- A free Google account for running the Colab notebook
- A free NVD API key — takes 2 minutes to get, instructions below

---

### Step 1 — Get Your Free NVD API Key

1. Go to https://nvd.nist.gov/developers/request-an-api-key
2. Enter your name and email address and submit
3. Check your email inbox — your key arrives within a few minutes
4. Copy the key and save it somewhere — you will need it in Step 4

---

### Step 2 — Download This Repository

1. Click the green **Code** button at the top of this page
2. Click **Download ZIP**
3. Unzip the downloaded folder on your computer

---

### Step 3 — Install Required Python Libraries

Open a terminal or command prompt and run:

```bash
pip install requests pandas python-dotenv bandit
```

Wait for the installation to finish before moving on.

---

### Step 4 — Phase 0: Scan the Source Code (Kali Linux)

First clone one of the three benchmark applications:

```bash
# Option A — Online Boutique
git clone https://github.com/GoogleCloudPlatform/microservices-demo.git

# Option B — TeaStore
git clone https://github.com/DescartesResearch/TeaStore.git

# Option C — Train Ticket
git clone https://github.com/FudanSELab/train-ticket.git
```

Then run the scanner for your chosen application:

```bash
python3 phase0/dependency_parser.py
```

This scans all code files and extracts every software package the application uses.

---

### Step 5 — Phase 1: NVD Enrichment (Google Colab)

Phase 1 runs in Google Colab because it needs internet access to query the NVD API.

1. Open the file `phase1/KAVACH_Part_B_Impl.ipynb` in this repository
2. Click **Open in Colab** at the top of the file
3. In Colab, go to **Runtime → Run all**
4. When prompted, enter your NVD API key from Step 1
5. Wait for all cells to finish running
6. Download the output JSON files to your computer

This step queries the National Vulnerability Database for every package found in Phase 0 and retrieves real CVE records with CVSS severity scores.

---

### Step 6 — Run the Full Pipeline (Phases 2 to 6)

```bash
# For Online Boutique
python3 pipeline/kavach_pipeline.py --scenario online_boutique

# For TeaStore
python3 pipeline/kavach_pipeline.py --scenario teastore

# For Train Ticket
python3 pipeline/kavach_pipeline.py --scenario train_ticket
```

When it finishes you will see a summary 


---

### Step 7 — Read Your Results

All output files are saved in the `results/` folder. The most important file is `phase6_reports.json` which contains a full ranked list of recommended fixes for every vulnerability found. Open it with any text editor.

---

### What Each Phase Does in Plain English

| Phase | What It Does |
|-------|-------------|
| Phase 0 | Scans the application source code to find all software packages being used |
| Phase 1 | Looks up each package in the National Vulnerability Database to find known security problems |
| Phase 2 | Identifies the type of weakness behind each security problem |
| Phase 3 | Retrieves specific fix recommendations from MITRE and CIS — the two leading security authorities |
| Phase 4 | Removes any recommendations that cannot work in your specific environment |
| Phase 5 | Ranks remaining recommendations from most to least effective using a weighted score |
| Phase 6 | Produces a clear report telling you exactly what to fix and in what order |

---

### Troubleshooting

| Problem | Solution |
|---------|---------|
| `python3: command not found` | Install Python from https://www.python.org/downloads/ |
| `pip: command not found` | Try `python3 -m pip install requests pandas python-dotenv bandit` |
| `ModuleNotFoundError` | Run the pip install command again from Step 3 |
| NVD API returns empty results | Check your API key has no extra spaces around it |
| File not found error | Make sure you are running commands from inside the KAVACH-Execute-Phase folder |

---

