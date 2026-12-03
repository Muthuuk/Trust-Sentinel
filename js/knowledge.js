/* knowledge.js - the knowledge base the four Trust-Sentinel agents reason over.
 *
 * Everything here is plain data so that clinicians, security staff and auditors can read and
 * change it without touching the agents' code. It is a teaching summary written for this
 * research prototype: it paraphrases public frameworks and is NOT a substitute for the
 * official texts (the links are given so readers can check the source).
 *
 *   CONTROLS     safeguards an AI system may have, grouped by V-EGRCSPbyD dimension
 *   AI_THREATS   threats to AI itself (OWASP Top 10 for LLM Applications 2025 + classic ML attacks)
 *   CYBER_THREATS attacks on the hospital or the app around the AI (NCSC / Cyber Essentials view)
 *   HAZARDS      clinical-safety hazards for the risk register (DCB0129-style)
 *   REGULATIONS  obligations by jurisdiction (UK, EU, US, International)
 *   PROFILES     example AI systems to assess (the author's open-source clinical agent apps + one made-up LLM chatbot)
 */
(function (global) {
  "use strict";

  // V-EGRCSPbyD: Validation, Ethics, Governance, Risk, Compliance, Security, Privacy - by design.
  const DIMENSIONS = {
    V: "Validation", E: "Ethics", G: "Governance", R: "Risk", C: "Compliance", S: "Security", P: "Privacy",
  };

  // id, text, dimension, weight (1 = good practice, 2 = important, 3 = essential), group shown in the form
  const CONTROLS = [
    // Validation
    { id: "valInternal", text: "Tested on held-out data, with results published", dim: "V", w: 2, group: "Evidence", phase: "VER" },
    { id: "valExternal", text: "Tested on data from another hospital or population (external validation)", dim: "V", w: 3, group: "Evidence", phase: "VAL" },
    { id: "valClinical", text: "Evaluated by clinicians in a pilot or silent-mode study", dim: "V", w: 3, group: "Evidence", phase: "VAL" },
    { id: "monitor", text: "Performance and data drift monitored after go-live", dim: "V", w: 2, group: "Evidence", phase: "OPS" },
    // Ethics
    { id: "bias", text: "Checked for unfair performance across age, sex and ethnic groups", dim: "E", w: 3, group: "People", phase: "VER" },
    { id: "explain", text: "Explains each result in plain language (reasons, not just a score)", dim: "E", w: 2, group: "People", phase: "DES" },
    { id: "humanSignoff", text: "A named clinician makes and signs the final decision", dim: "E", w: 3, group: "People", phase: "DES" },
    { id: "patientVoice", text: "Patients or the public involved in design and testing", dim: "E", w: 1, group: "People", phase: "REQ" },
    { id: "eqia", text: "Equality impact assessment (who could be left out or harmed)", dim: "E", w: 2, group: "People", phase: "REQ" },
    { id: "access", text: "Accessible: plain language, larger text, screen readers, other languages", dim: "E", w: 1, group: "People", phase: "DES" },
    { id: "optOut", text: "Patients can opt out or ask for care without the AI", dim: "E", w: 2, group: "People", phase: "DES" },
    { id: "coi", text: "Conflicts of interest and funding declared", dim: "E", w: 1, group: "People", phase: "REQ" },
    { id: "green", text: "Environmental cost (energy, hardware) considered", dim: "E", w: 1, group: "People", phase: "DES" },
    // Governance
    { id: "owner", text: "Named clinical safety officer and accountable owner", dim: "G", w: 3, group: "Organisation", phase: "REQ" },
    { id: "modelCard", text: "Model card or documentation of purpose, data and limits", dim: "G", w: 2, group: "Organisation", phase: "BLD" },
    { id: "versioning", text: "Version control with release records (e.g. Git + DOI)", dim: "G", w: 1, group: "Organisation", phase: "BLD" },
    { id: "training", text: "Users trained, including on the tool's limits", dim: "G", w: 2, group: "Organisation", phase: "OPS" },
    { id: "feedback", text: "Route for users to report problems and give feedback", dim: "G", w: 1, group: "Organisation", phase: "OPS" },
    // Risk
    { id: "safetyCase", text: "Clinical safety case and hazard log (e.g. DCB0129 / DCB0160)", dim: "R", w: 3, group: "Safety", phase: "REQ" },
    { id: "hardRules", text: "Hard safety rules that always override the AI", dim: "R", w: 3, group: "Safety", phase: "DES" },
    { id: "uncertainty", text: "Flags uncertainty or out-of-range input instead of guessing", dim: "R", w: 2, group: "Safety", phase: "DES" },
    { id: "fallback", text: "Safe fallback when the tool is down (manual process)", dim: "R", w: 2, group: "Safety", phase: "OPS" },
    // Compliance
    { id: "dpia", text: "Data protection impact assessment (DPIA) completed", dim: "C", w: 3, group: "Legal", phase: "REQ" },
    { id: "regClass", text: "Medical-device status decided and documented", dim: "C", w: 3, group: "Legal", phase: "REQ" },
    { id: "consent", text: "Clear notice to users; consent where needed", dim: "C", w: 2, group: "Legal", phase: "DES" },
    { id: "supplier", text: "Supplier and component assurance (software bill of materials)", dim: "C", w: 1, group: "Legal", phase: "BLD" },
    // Security
    { id: "auth", text: "User log-in with multi-factor authentication", dim: "S", w: 3, group: "Security", phase: "BLD" },
    { id: "roles", text: "Role-based access (people see only what they need)", dim: "S", w: 2, group: "Security", phase: "DES" },
    { id: "https", text: "Encryption in transit (HTTPS)", dim: "S", w: 3, group: "Security", phase: "BLD" },
    { id: "patching", text: "Security updates applied within 14 days", dim: "S", w: 3, group: "Security", phase: "OPS" },
    { id: "inputCheck", text: "Input checking and output filtering", dim: "S", w: 2, group: "Security", phase: "BLD" },
    { id: "rateLimit", text: "Rate limiting and abuse protection", dim: "S", w: 1, group: "Security", phase: "BLD" },
    { id: "pentest", text: "Independent penetration test", dim: "S", w: 2, group: "Security", phase: "VER" },
    { id: "auditLog", text: "Tamper-evident audit log of use and decisions", dim: "S", w: 2, group: "Security", phase: "BLD" },
    { id: "incidentPlan", text: "Incident response plan, rehearsed", dim: "S", w: 2, group: "Security", phase: "OPS" },
    { id: "backups", text: "Tested backups kept offline", dim: "S", w: 2, group: "Security", phase: "OPS" },
    // Privacy
    { id: "minimise", text: "Collects the minimum data needed (or none)", dim: "P", w: 3, group: "Privacy", phase: "REQ" },
    { id: "encryptRest", text: "Encryption of stored data", dim: "P", w: 2, group: "Privacy", phase: "BLD" },
    { id: "retention", text: "Retention limits and deletion", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "pseudo", text: "Pseudonymised or synthetic data for development and testing", dim: "P", w: 2, group: "Privacy", phase: "BLD" },
    { id: "privacyNotice", text: "Plain-language privacy notice (what data, why, how long, who sees it)", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "rights", text: "Process for people's data rights (access, correction, erasure, objection)", dim: "P", w: 2, group: "Privacy", phase: "OPS" },
    { id: "sharing", text: "Data sharing agreements with every organisation that receives data", dim: "P", w: 2, group: "Privacy", phase: "REQ" },
    { id: "transfers", text: "Safeguards for any data sent abroad (e.g. adequacy or contract clauses)", dim: "P", w: 2, group: "Privacy", phase: "DES" },
    { id: "deidTest", text: "Re-identification risk tested (e.g. k-anonymity) before data is shared", dim: "P", w: 2, group: "Privacy", phase: "VER" },
  ];

  // Controls that only matter when the system has a given feature. Missing ones are "not applicable".
  const APPLIES = {
    auth: (p) => p.data !== "none" || p.deploy === "ehr",
    roles: (p) => p.data !== "none" || p.deploy === "ehr",
    encryptRest: (p) => p.data !== "none",
    retention: (p) => p.data !== "none",
    rateLimit: (p) => p.deploy !== "browser",
    auditLog: (p) => p.purpose !== "education",
    regClass: (p) => p.purpose !== "education",
    optOut: (p) => p.purpose !== "education",
    rights: (p) => p.data !== "none",
    sharing: (p) => p.data !== "none",
    transfers: (p) => p.data !== "none",
    deidTest: (p) => p.data !== "none",
    privacyNotice: (p) => p.data !== "none" || p.users !== "clinicians",
  };

  // Life-cycle phases of the V model: the left arm specifies and builds, the right arm checks each level.
  // Requirements are proven by clinical validation, design by verification testing; build sits at the base.
  const PHASES = [
    { id: "REQ", name: "Requirements", arm: "left", pair: "VAL" },
    { id: "DES", name: "Design", arm: "left", pair: "VER" },
    { id: "BLD", name: "Build", arm: "base" },
    { id: "VER", name: "Verify (testing)", arm: "right", pair: "DES" },
    { id: "VAL", name: "Validate (clinical)", arm: "right", pair: "REQ" },
    { id: "OPS", name: "Operate and monitor", arm: "after" },
  ];

  /* Ethics by Design: the six WHO principles for AI in health, with the safeguards that give evidence for each. */
  const ETHICS_PRINCIPLES = [
    { name: "Protect human autonomy", plain: "People, not machines, stay in control of care decisions; patients can say no.", controls: ["humanSignoff", "optOut", "consent", "explain"] },
    { name: "Promote well-being, safety and the public interest", plain: "The tool does more good than harm and is safe and accurate.", controls: ["valExternal", "valClinical", "hardRules", "safetyCase", "monitor"] },
    { name: "Ensure transparency, explainability and intelligibility", plain: "People can understand what the tool does, how well it works and why it gave an answer.", controls: ["explain", "modelCard", "privacyNotice"] },
    { name: "Foster responsibility and accountability", plain: "Someone is answerable, mistakes can be traced and people can complain or get redress.", controls: ["owner", "auditLog", "feedback", "coi"] },
    { name: "Ensure inclusiveness and equity", plain: "It works fairly for everyone, whatever their age, sex, ethnicity, disability or language.", controls: ["bias", "eqia", "access", "patientVoice"] },
    { name: "Promote AI that is responsive and sustainable", plain: "It is monitored and improved in use, and its environmental and financial cost is justified.", controls: ["monitor", "feedback", "green", "training"] },
  ];

  /* Privacy by Design: the seven UK GDPR principles (Article 5), with the safeguards that give evidence for each. */
  const PRIVACY_PRINCIPLES = [
    { name: "Lawfulness, fairness and transparency", plain: "A legal reason to use the data, used in ways people would expect, and explained to them.", controls: ["dpia", "privacyNotice", "consent"] },
    { name: "Purpose limitation", plain: "Data is used only for the purpose people were told about.", controls: ["dpia", "sharing"] },
    { name: "Data minimisation", plain: "Only the data really needed is collected.", controls: ["minimise", "pseudo"] },
    { name: "Accuracy", plain: "Data is kept correct and up to date, and people can correct it.", controls: ["rights", "monitor"] },
    { name: "Storage limitation", plain: "Data is kept no longer than needed, then deleted.", controls: ["retention"] },
    { name: "Integrity and confidentiality (security)", plain: "Data is protected against loss, theft and misuse.", controls: ["encryptRest", "https", "roles", "auth", "deidTest", "transfers"] },
    { name: "Accountability", plain: "The organisation can show how it complies.", controls: ["dpia", "owner", "auditLog", "rights"] },
  ];

  /* AI threats. `when` says which systems the threat applies to. Severity 1-5 (impact on patients or data). */
  const AI_THREATS = [
    { id: "LLM01", name: "Prompt injection", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 5,
      what: "Hidden or crafted instructions in a message, document or web page make the model ignore its rules.",
      controls: ["inputCheck", "hardRules", "humanSignoff"], fix: "Treat all text as untrusted; keep safety rules outside the model; never let model output act without a human check." },
    { id: "LLM02", name: "Sensitive information disclosure", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") || p.data === "identifiable", sev: 5,
      what: "The system reveals patient details or confidential data in its answers or logs.",
      controls: ["minimise", "roles", "inputCheck"], fix: "Do not put identifiable data into prompts or training; filter outputs; restrict who can query." },
    { id: "LLM03", name: "Supply-chain weakness", src: "OWASP LLM Top 10 (2025)", when: () => true, sev: 3,
      what: "A third-party model, library or dataset is outdated, tampered with or has a hidden flaw.",
      controls: ["supplier", "patching", "versioning"], fix: "Keep a software bill of materials, pin versions, patch quickly and check sources." },
    { id: "LLM04", name: "Data and model poisoning", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("ml") || p.models.includes("llm"), sev: 4,
      what: "Bad or manipulated training data teaches the model wrong patterns.",
      controls: ["valExternal", "monitor", "versioning"], fix: "Control and document training data; validate on independent data; monitor for sudden changes." },
    { id: "LLM05", name: "Improper output handling", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") || p.agentic, sev: 4,
      what: "Model output is passed straight into another system (record, order, web page) without checks.",
      controls: ["inputCheck", "humanSignoff"], fix: "Validate and escape output before any other system uses it." },
    { id: "LLM06", name: "Excessive agency", src: "OWASP LLM Top 10 (2025)", when: (p) => p.agentic, sev: 5,
      what: "The agent can take actions (send messages, write orders, change records) beyond what is safe.",
      controls: ["humanSignoff", "roles", "auditLog"], fix: "Give the agent the fewest permissions possible and require approval for any action." },
    { id: "LLM07", name: "System prompt leakage", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 2,
      what: "Hidden instructions are revealed, exposing internal rules or secrets.",
      controls: ["inputCheck"], fix: "Never put passwords or keys in prompts; assume prompts can be read." },
    { id: "LLM08", name: "Vector and embedding weaknesses", src: "OWASP LLM Top 10 (2025)", when: (p) => p.rag, sev: 3,
      what: "The document store used for retrieval leaks data or is filled with misleading documents.",
      controls: ["roles", "supplier", "inputCheck"], fix: "Control who can add documents; apply access rights to retrieval." },
    { id: "LLM09", name: "Misinformation (confident but wrong answers)", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm"), sev: 5,
      what: "The model invents facts or references that sound right.",
      controls: ["explain", "humanSignoff", "valClinical", "uncertainty"], fix: "Ground answers in checked sources, show sources and keep a clinician in the loop." },
    { id: "LLM10", name: "Unbounded consumption", src: "OWASP LLM Top 10 (2025)", when: (p) => p.models.includes("llm") && p.deploy !== "browser", sev: 2,
      what: "Floods of requests run up costs or take the service down.",
      controls: ["rateLimit", "monitor"], fix: "Rate limits, quotas and cost alerts." },
    { id: "ML-EV", name: "Evasion (adversarial input)", src: "Classic ML attack (MITRE ATLAS)", when: (p) => p.models.includes("ml"), sev: 3,
      what: "Inputs are nudged so the model gives a chosen answer, e.g. to gain or avoid a referral.",
      controls: ["inputCheck", "uncertainty", "hardRules"], fix: "Check inputs are clinically plausible; keep hard rules independent of the model." },
    { id: "ML-EX", name: "Model extraction and inversion", src: "Classic ML attack (MITRE ATLAS)", when: (p) => p.models.includes("ml") && p.deploy !== "browser", sev: 2,
      what: "Repeated queries copy the model or recover details of the training data.",
      controls: ["rateLimit", "auth", "pseudo"], fix: "Limit queries, require log-in for bulk use, train on pseudonymised data." },
    { id: "ML-DR", name: "Silent performance drift", src: "Model risk (NIST AI RMF)", when: (p) => p.models.includes("ml") || p.models.includes("llm"), sev: 4,
      what: "Patients, tests or coding change over time, so accuracy falls without anyone noticing.",
      controls: ["monitor", "valExternal"], fix: "Monitor performance and input data monthly; set a threshold that triggers review." },
    { id: "AUTO", name: "Automation bias", src: "Human factors", when: (p) => p.purpose !== "education", sev: 4,
      what: "Busy staff accept the tool's answer without checking, even when it is wrong.",
      controls: ["explain", "training", "uncertainty", "humanSignoff"], fix: "Show reasons and uncertainty, train users, audit agreement rates." },
  ];

  /* Cyber threats to the service around the AI. Controls map to the five Cyber Essentials controls and more.
   * needsData: only applies when the system holds patient data; sevNoData: lower impact when it holds none
   * (an attacker could still deface or tamper with the tool, but no records can be stolen). */
  const CYBER_THREATS = [
    { id: "RANS", name: "Ransomware", sev: 5, likely: 4, controls: ["patching", "backups", "auth", "incidentPlan"],
      what: "Malicious software encrypts systems and data and demands payment; services stop." },
    { id: "PHISH", name: "Phishing and stolen passwords", sev: 4, sevNoData: 2, likely: 5, controls: ["auth", "training", "roles"],
      what: "Staff are tricked into giving passwords, which are then used to log in." },
    { id: "BRUTE", name: "Password guessing (brute force / credential stuffing)", sev: 4, sevNoData: 2, likely: 4, controls: ["auth", "rateLimit", "auditLog"],
      what: "Automated tools try many passwords or leaked username-password pairs." },
    { id: "VULN", name: "Unpatched software exploited", sev: 4, likely: 4, controls: ["patching", "supplier", "pentest"],
      what: "Attackers use a known flaw in software that has not been updated." },
    { id: "INSIDER", name: "Insider misuse (snooping on records)", needsData: true, sev: 4, likely: 3, controls: ["roles", "auditLog", "training"],
      what: "An authorised user looks at or copies records they have no reason to see." },
    { id: "DDOS", name: "Denial of service", sev: 3, likely: 3, controls: ["rateLimit", "fallback", "monitor"],
      what: "Floods of traffic make the service unavailable." },
    { id: "SUPPLY", name: "Supplier compromise", sev: 4, likely: 3, controls: ["supplier", "incidentPlan", "roles"],
      what: "A software or IT supplier is breached and used as a route in (as in recent attacks on NHS suppliers)." },
    { id: "EXFIL", name: "Data exfiltration", needsData: true, sev: 5, likely: 3, controls: ["encryptRest", "auditLog", "roles", "minimise"],
      what: "Large amounts of data are copied out of the organisation." },
  ];

  /* Clinical-safety hazards for the risk register (severity and likelihood 1-5, before controls). */
  const HAZARDS = [
    { id: "H1", name: "Wrong or misleading output leads to harm", sev: 4, likely: 3, controls: ["valExternal", "valClinical", "hardRules", "humanSignoff"], when: (p) => p.purpose !== "education" },
    { id: "H2", name: "A red-flag or emergency is missed", sev: 5, likely: 2, controls: ["hardRules", "valClinical", "uncertainty"], when: (p) => ["triage", "monitoring", "treatment"].includes(p.purpose) },
    { id: "H3", name: "Unfair performance for some patient groups", sev: 4, likely: 3, controls: ["bias", "valExternal", "patientVoice"], when: (p) => p.models.includes("ml") || p.models.includes("llm") },
    { id: "H4", name: "Over-reliance on the tool (automation bias)", sev: 4, likely: 3, controls: ["explain", "training", "humanSignoff"], when: (p) => p.purpose !== "education" },
    { id: "H5", name: "Tool unavailable when needed", sev: 3, likely: 3, controls: ["fallback", "monitor", "backups"], when: () => true },
    { id: "H6", name: "Accuracy falls over time (drift)", sev: 4, likely: 3, controls: ["monitor", "valExternal"], when: (p) => p.models.includes("ml") || p.models.includes("llm") },
    { id: "H7", name: "Personal data breach", sev: 4, likely: 2, controls: ["minimise", "encryptRest", "auth", "roles", "https"], when: (p) => p.data !== "none" },
    { id: "H8", name: "Wrong medicine or dose suggested", sev: 5, likely: 2, controls: ["hardRules", "humanSignoff", "valClinical"], when: (p) => p.purpose === "treatment" },
    { id: "H9", name: "Patient misunderstands advice and delays care", sev: 4, likely: 3, controls: ["explain", "consent", "patientVoice", "hardRules"], when: (p) => p.users !== "clinicians" },
    { id: "H10", name: "Agent takes an unsafe action on its own", sev: 5, likely: 2, controls: ["humanSignoff", "roles", "auditLog"], when: (p) => p.agentic },
  ];

  /* Regulations: obligations by jurisdiction. `when` limits an item to systems it applies to;
   * `controls` lists the safeguards that provide evidence for it. */
  const REGULATIONS = {
    UK: { name: "United Kingdom", items: [
      { law: "UK GDPR and Data Protection Act 2018", duty: "Lawful basis for processing health data, a DPIA for high-risk processing, and breach reports to the ICO within 72 hours when required.", controls: ["dpia", "minimise", "incidentPlan"], when: (p) => p.data !== "none", url: "https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/" },
      { law: "UK Medical Devices Regulations 2002 (MHRA): software and AI as a medical device", duty: "Decide whether the tool is a medical device by its intended purpose; if so, classify it, keep technical documentation and register it before clinical use.", controls: ["regClass", "valClinical", "safetyCase", "modelCard"], when: (p) => p.purpose !== "education", url: "https://www.gov.uk/government/publications/software-and-artificial-intelligence-ai-as-a-medical-device" },
      { law: "NHS clinical safety standards DCB0129 (manufacturer) and DCB0160 (deploying organisation)", duty: "Clinical risk management with a clinical safety officer, hazard log and safety case.", controls: ["safetyCase", "owner"], when: (p) => p.purpose !== "education", url: "https://digital.nhs.uk/data-and-information/information-standards/governance/latest-activity/standards-and-collections/dcb0129-clinical-risk-management-its-application-in-the-manufacture-of-health-it-systems" },
      { law: "NHS Digital Technology Assessment Criteria (DTAC)", duty: "Evidence on clinical safety, data protection, technical security, interoperability and usability before NHS adoption.", controls: ["safetyCase", "dpia", "pentest", "auth"], when: () => true, url: "https://transform.england.nhs.uk/key-tools-and-info/digital-technology-assessment-criteria-dtac/" },
      { law: "Data Security and Protection Toolkit (DSPT)", duty: "Annual self-assessment against the NHS data security standards for organisations with access to NHS patient data.", controls: ["training", "patching", "backups", "incidentPlan"], when: (p) => p.data !== "none", url: "https://www.dsptoolkit.nhs.uk/" },
      { law: "Cyber Essentials (NCSC)", duty: "Five basic controls: firewalls, secure configuration, user access control, malware protection and security update management.", controls: ["patching", "auth", "roles"], when: () => true, url: "https://www.ncsc.gov.uk/cyberessentials/overview" },
    ] },
    EU: { name: "European Union", items: [
      { law: "EU AI Act", duty: "AI that is a medical device needing third-party conformity assessment is classed as high-risk: risk management, data governance, technical documentation, logging, transparency, human oversight, accuracy and cybersecurity.", controls: ["safetyCase", "modelCard", "auditLog", "humanSignoff", "explain", "valExternal"], when: (p) => p.purpose !== "education", url: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj" },
      { law: "EU AI Act transparency duties", duty: "People must be told when they are talking to an AI system such as a chatbot.", controls: ["consent"], when: (p) => p.models.includes("llm") && p.users !== "clinicians", url: "https://eur-lex.europa.eu/eli/reg/2024/1689/oj" },
      { law: "EU Medical Device Regulation (MDR 2017/745)", duty: "Software intended for diagnosis or treatment decisions is usually class IIa or higher (Rule 11) and needs CE marking through a notified body.", controls: ["regClass", "valClinical", "safetyCase"], when: (p) => p.purpose !== "education", url: "https://eur-lex.europa.eu/eli/reg/2017/745/oj" },
      { law: "EU GDPR", duty: "Health data is special-category data: lawful basis and condition, DPIA, data minimisation and breach notification within 72 hours.", controls: ["dpia", "minimise", "encryptRest", "incidentPlan"], when: (p) => p.data !== "none", url: "https://eur-lex.europa.eu/eli/reg/2016/679/oj" },
      { law: "NIS2 Directive", duty: "Healthcare providers are covered entities: cyber risk management and incident reporting.", controls: ["incidentPlan", "patching", "supplier", "backups"], when: (p) => p.deploy !== "browser", url: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj" },
    ] },
    US: { name: "United States", items: [
      { law: "HIPAA Privacy and Security Rules", duty: "Administrative, physical and technical safeguards for protected health information; breach notification without unreasonable delay and within 60 days.", controls: ["auth", "roles", "auditLog", "encryptRest", "https", "incidentPlan"], when: (p) => p.data !== "none", url: "https://www.hhs.gov/hipaa/for-professionals/security/index.html" },
      { law: "FDA: AI-enabled device software functions", duty: "Device software needs the right marketing pathway; a predetermined change control plan (PCCP) lets a model be updated within agreed limits.", controls: ["regClass", "valClinical", "monitor", "versioning"], when: (p) => p.purpose !== "education", url: "https://www.fda.gov/medical-devices/software-medical-device-samd/artificial-intelligence-and-machine-learning-software-medical-device" },
      { law: "NIST AI Risk Management Framework (AI RMF 1.0) and Generative AI Profile", duty: "Voluntary framework: Govern, Map, Measure and Manage AI risks.", controls: ["owner", "safetyCase", "monitor", "bias"], when: () => true, url: "https://www.nist.gov/itl/ai-risk-management-framework" },
    ] },
    INT: { name: "International standards", items: [
      { law: "ISO/IEC 42001:2023 AI management systems", duty: "An organisation-wide management system for responsible AI: policy, roles, risk assessment, impact assessment and continual improvement.", controls: ["owner", "training", "feedback", "monitor"], when: () => true, url: "https://www.iso.org/standard/81230.html" },
      { law: "ISO/IEC 23894:2023 AI risk management", duty: "Guidance on identifying, assessing and treating AI-specific risks.", controls: ["safetyCase", "monitor"], when: () => true, url: "https://www.iso.org/standard/77304.html" },
      { law: "ISO 14971:2019 and IEC 62304", duty: "Risk management and software life-cycle processes for medical device software.", controls: ["safetyCase", "versioning", "valInternal"], when: (p) => p.purpose !== "education", url: "https://www.iso.org/standard/72704.html" },
      { law: "ISO/IEC 27001:2022 information security", duty: "An information security management system with risk-based controls.", controls: ["patching", "roles", "backups", "incidentPlan"], when: () => true, url: "https://www.iso.org/standard/27001" },
      { law: "WHO guidance on ethics and governance of AI for health", duty: "Six principles: autonomy, safety and well-being, transparency, accountability, equity and sustainability.", controls: ["humanSignoff", "explain", "bias", "owner"], when: () => true, url: "https://www.who.int/publications/i/item/9789240029200" },
    ] },
  };

  /* Example AI systems. The settings describe each public demo as the author built it; edit them to match a real deployment.
   * purpose: education | triage | monitoring | treatment;  users: patients | clinicians | both
   * models: rules / ml / llm;  data: none | pseudonymised | identifiable;  deploy: browser | server | ehr */
  const PROFILES = {
    "SpA-Sentinel (ankylosing spondylitis)": { purpose: "triage", users: "both", models: ["rules", "ml"], data: "none", deploy: "server", agentic: false, rag: false,
      controls: ["valInternal", "explain", "humanSignoff", "modelCard", "versioning", "feedback", "hardRules", "uncertainty", "consent", "https", "minimise", "pseudo", "patching"] },
    "IBD-Sentinel (Crohn's, colitis, stoma)": { purpose: "monitoring", users: "both", models: ["rules", "ml"], data: "none", deploy: "browser", agentic: false, rag: false,
      controls: ["valInternal", "explain", "humanSignoff", "modelCard", "versioning", "feedback", "hardRules", "https", "minimise", "pseudo"] },
    "VirtualMDT-Rx (prescribing review)": { purpose: "treatment", users: "clinicians", models: ["rules", "ml"], data: "pseudonymised", deploy: "server", agentic: false, rag: false,
      controls: ["valInternal", "explain", "humanSignoff", "modelCard", "versioning", "feedback", "hardRules", "uncertainty", "auditLog", "https", "minimise", "pseudo", "consent", "roles"] },
    "Example: hospital chatbot using a large language model (made-up)": { purpose: "triage", users: "patients", models: ["llm"], data: "identifiable", deploy: "server", agentic: true, rag: true,
      controls: ["https", "consent", "auth", "patching"] },
  };

  const api = { DIMENSIONS, CONTROLS, APPLIES, PHASES, ETHICS_PRINCIPLES, PRIVACY_PRINCIPLES, AI_THREATS, CYBER_THREATS, HAZARDS, REGULATIONS, PROFILES };
  global.TSKnowledge = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
