# Trust-Sentinel

**Six cooperating AI agents for trust, ethics, privacy, AI security, cyber defence and risk in clinical AI** (ABH 2027 research prototype, companion to the book *Building Trustworthy Clinical AI*)

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Muthuuk/Trust-Sentinel/blob/main/notebooks/Trust_Sentinel_Colab.ipynb)
[![Live app](https://img.shields.io/badge/Live%20app-trust--sentinel.onrender.com-1B6F7A)](https://trust-sentinel.onrender.com)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24804831.svg)](https://doi.org/10.5281/zenodo.24804831)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue)](LICENSE)

| | |
|---|---|
| **Try the live app** | https://trust-sentinel.onrender.com (the free host can take up to a minute to wake up) |
| **Run in Google Colab** | [Open the notebook](https://colab.research.google.com/github/Muthuuk/Trust-Sentinel/blob/main/notebooks/Trust_Sentinel_Colab.ipynb): runs the same agent code for four example systems, a V-model heat map, a fairness check on a made-up biased model, a k-anonymity and l-diversity check, and machine-learning attack hunting (Isolation Forest) |
| **User guide** | [guide.html](https://trust-sentinel.onrender.com/guide.html) |
| **Give feedback** | [Evaluation form](https://trust-sentinel.onrender.com/feedback.html) (about 8 minutes, anonymous) |

## What it does

Describe a clinical AI system once - its purpose, users, data, where it runs, the kind of AI and the safeguards it has - and choose the regulations to check (UK, EU, US, international). Then:

| Agent | What it does |
|---|---|
| 🤝 **Trust agent** | Scores trust out of 100 across the seven V-EGRCSPbyD dimensions (Validation, Ethics, Governance, Risk, Compliance, Security, Privacy) and lists the essential safeguards missing |
| ⚖️ **Ethics by Design agent** | Checks the six WHO principles for AI in health and runs a fairness check (sensitivity gap and the four-fifths rule) on results split by patient group |
| 🔒 **Privacy by Design agent** | Checks the seven UK/EU GDPR principles, screens whether a DPIA is needed, and tests a data extract for re-identification risk (k-anonymity) with generalisation and suppression |
| 🛡️ **AI security agent** | Rates the attacks that apply to the AI itself (OWASP Top 10 for LLM Applications 2025, evasion, poisoning, drift, automation bias) and checks messages for prompt injection and personal data (with the NHS-number check digit) |
| 🚨 **Cyber attack agent** | Rates attacks on the service (ransomware, phishing, password guessing, insider misuse, supplier compromise, data theft), checks the five Cyber Essentials controls, and hunts for attacks in an access log with rules and robust statistics |
| 📋 **Risk agent** | DCB0129-style register with heat map, knock-on (domino) chains, what-if stress-test scenarios, the prevent/detect/correct mix of safeguards, and an early-warning sign, owner and review date for every risk (after Makhanya, 2024) |
| 🔎 **Code check (optional)** | Reads a project's files or a public GitHub link inside the browser and flags unsafe packages, secrets in code, personal data in data files, risky code and missing tests, licence or model card; finds the AI models and suppliers used and checks them against the AI Incident Database; findings feed the risk register |
| 🧾 **Incident evidence** | Each AI model or supplier a system uses is checked against the weekly-refreshed AI Incident Database; recorded harms raise the linked risks by one step and add a supplier-review action to the plan |
| 📜 **Compliance** | UK GDPR, MHRA, DCB0129/0160, DTAC, DSPT, Cyber Essentials; EU AI Act, MDR, GDPR, NIS2; HIPAA, FDA, NIST AI RMF; ISO/IEC 42001, 23894, 27001, ISO 14971 / IEC 62304, WHO |
| 📈 **Predict & prevent** | Machine-learning models trained on open data, plus a CVE-style check of any AI tool against the AI Incident Database: which known-exploited vulnerabilities (CISA KEV) are most likely to be used in ransomware, how likely a healthcare breach is to be large (US HHS breach reports), and what goes wrong with AI in health (GenAI incidents dataset) |
| 🔺 **V model** | Places every safeguard and all seven dimensions on the V-model life cycle (requirements, design, build, verify, validate, operate) and shows the weakest phase |
| 🎯 **Orchestrator** | Merges every finding into one action plan, ranked by how many agents need each safeguard and how serious the risks are |

The author's open-source clinical AI apps (SpA-Sentinel, IBD-Sentinel, VirtualMDT-Rx) and a made-up hospital chatbot serve as worked examples. Everything runs in the browser; nothing is sent anywhere.

## Files

- `js/knowledge.js` - the knowledge base as readable data (safeguards, threats, hazards, regulations, example systems)
- `js/agents.js` - the agents and the orchestrator
- `js/app.js` - the screens; `js/core.js` and `js/charts.js` - shared 3D interface and charts
- `data/sample_access_log.csv` - made-up hospital access log (made by `data/make_sample_log.py`)
- `tools/export_results.js` - runs the agents from the command line and prints JSON (used by the Colab notebook)
- `tests/test_agents.js` - run with `node tests/test_agents.js`

## Important

Trust-Sentinel is a research prototype for teaching and evaluation. Its knowledge base summarises public frameworks in plain language and is **not legal, regulatory or security advice**. Always check the official texts and take specialist advice. Do not enter real patient data, passwords or live security logs.

## Author and citation

Prof Muthu Ramachandran, Forti5 Technologies Ltd and CAIDS, University of South Africa (ORCID [0000-0002-5303-3100](https://orcid.org/0000-0002-5303-3100)).
Please cite using [CITATION.cff](CITATION.cff) or:

> Ramachandran, M. (2026). *Trust-Sentinel: AI agents for trust, ethics, privacy, AI security, cyber defence and risk management in clinical AI* (Version 1.0.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.24804831

 Accompanies an ABH 2027 conference paper: [ABH 2027, Rome, 22-23 July 2027](https://abh.scitevents.org/Home.aspx).


## Open datasets

| Dataset | Used for | Source and licence |
|---|---|---|
| `data/open/cisa_kev.csv` | Ransomware-use predictor and patch-first list (tile 12) | US CISA Known Exploited Vulnerabilities catalogue, via github.com/cisagov/kev-data (US Government work, public domain) |
| `data/open/hhs_breaches_2021_2023.csv` | Breach-size predictor (tile 12) | US HHS Office for Civil Rights breach portal, cases under investigation 19 Jul 2021 - 10 Aug 2023, copy from github.com/vagombos/Healthcare_Data_Breaches_Analysis (US Government data) |
| `data/open/aiid_incidents.json` | CVE-style check of AI tools and organisations (tile 12, part 4) | AI Incident Database (incidentdatabase.ai), weekly snapshot of 23 Nov 2026; facts and links only (no report texts); CC BY-SA 4.0 unless otherwise noted; cite McGregor (2021) and each incident. Refreshed automatically every Tuesday by `.github/workflows/refresh-aiid.yml`, which runs `tools/build_aiid_index.py` on the latest official snapshot |
| `data/open/genai_incidents_health.json` | Health-related AI incidents (tile 12) | Health subset of Guilherme Junior, E. (2026) *GenAI & Agentic AI Security Incidents*, v2.14.0, CC BY 4.0, https://doi.org/10.5281/zenodo.20248675 |

Retrain the models with `python tools/train_predictors.py` (writes `data/predictors.json` and `data/model_metrics.json`).
