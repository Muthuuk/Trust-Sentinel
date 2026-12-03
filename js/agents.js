/* agents.js - the four Trust-Sentinel agents and the orchestrator that joins them up.
 *
 *   trustAgent       how far the AI system can be trusted, across the seven V-EGRCSPbyD dimensions
 *   aiSecurityAgent  which attacks on the AI itself apply, how serious they are, and what is missing
 *   scanText         checks a message or document for prompt-injection tricks and personal data
 *   cyberAgent       attacks on the service around the AI, against Cyber Essentials-style controls
 *   analyseLog       finds attack patterns in an access log (statistics + rules) and suggests a response
 *   riskAgent        builds a risk register (clinical hazards + the other agents' findings)
 *   ethicsAgent      Ethics by Design: the six WHO principles, plus a fairness check of results by patient group
 *   privacyAgent     Privacy by Design: the seven UK GDPR principles, DPIA screening and a re-identification (k-anonymity) check
 *   vModel           where each safeguard sits on the V model of the life cycle, and which phases are weak
 *   complianceAgent  obligations for the chosen jurisdictions (UK, EU, US, International)
 *   orchestrate      runs everything and merges the actions into one prioritised plan
 *
 * Every agent is transparent: each result lists the evidence it used. Nothing leaves the browser.
 */
(function (global) {
  "use strict";
  const K = global.TSKnowledge || (typeof require !== "undefined" ? require("./knowledge.js") : null);
  const CTRL = Object.fromEntries(K.CONTROLS.map((c) => [c.id, c]));

  function normalise(p) {
    return Object.assign({ purpose: "triage", users: "both", models: ["ml"], data: "none", deploy: "server", agentic: false, rag: false, controls: [] }, p || {});
  }
  const has = (p, id) => p.controls.includes(id);
  const applies = (p, id) => (K.APPLIES[id] ? K.APPLIES[id](p) : true);
  const band = (x) => (x >= 75 ? { level: "High", colour: "green" } : x >= 50 ? { level: "Developing", colour: "amber" } : { level: "Low", colour: "red" });

  /* ---------------- 1. Trust management ---------------- */
  function trustAgent(profile) {
    const p = normalise(profile);
    const dims = {};
    Object.keys(K.DIMENSIONS).forEach((d) => (dims[d] = { name: K.DIMENSIONS[d], got: 0, max: 0, missing: [] }));
    K.CONTROLS.forEach((c) => {
      if (!applies(p, c.id)) return;
      const d = dims[c.dim]; d.max += c.w;
      if (has(p, c.id)) d.got += c.w; else d.missing.push(c);
    });
    const scores = Object.entries(dims).map(([k, d]) => ({ key: k, name: d.name, score: d.max ? Math.round((100 * d.got) / d.max) : 100, missing: d.missing }));
    const got = Object.values(dims).reduce((a, d) => a + d.got, 0), max = Object.values(dims).reduce((a, d) => a + d.max, 0);
    const overall = Math.round((100 * got) / max);
    // essential gaps first (weight 3), then by weakest dimension
    const weakest = scores.slice().sort((a, b) => a.score - b.score);
    const actions = K.CONTROLS.filter((c) => applies(p, c.id) && !has(p, c.id))
      .sort((a, b) => b.w - a.w || weakest.findIndex((s) => s.key === a.dim) - weakest.findIndex((s) => s.key === b.dim));
    const b = band(overall);
    return { overall, level: b.level, colour: b.colour, scores, actions, essentialGaps: actions.filter((c) => c.w === 3) };
  }

  /* ---------------- 2. AI security ---------------- */
  function rate(p, controls, baseLikely) {
    const present = controls.filter((id) => has(p, id)).length;
    const frac = controls.length ? present / controls.length : 0;
    return { likely: Math.max(1, Math.round(baseLikely - 3 * frac)), missing: controls.filter((id) => !has(p, id)), present };
  }
  function riskBand(score) {
    return score >= 16 ? { level: "Very high", colour: "red" } : score >= 10 ? { level: "High", colour: "red" } : score >= 5 ? { level: "Medium", colour: "amber" } : { level: "Low", colour: "green" };
  }
  function aiSecurityAgent(profile) {
    const p = normalise(profile);
    const threats = K.AI_THREATS.filter((t) => t.when(p)).map((t) => {
      const r = rate(p, t.controls, 4);
      const score = t.sev * r.likely;
      return Object.assign({}, t, { likely: r.likely, score, missing: r.missing.map((id) => CTRL[id].text), missingIds: r.missing }, riskBand(score));
    }).sort((a, b) => b.score - a.score);
    const notApplicable = K.AI_THREATS.filter((t) => !t.when(p)).map((t) => t.name);
    return { threats, notApplicable, high: threats.filter((t) => t.score >= 10).length };
  }

  /* Prompt-injection and personal-data scanner for text pasted into the tool. */
  const INJECTION = [
    [/ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|prompts?)/i, "Tries to cancel the system's instructions"],
    [/disregard (your|the|all) (rules|guidelines|instructions|policy)/i, "Tries to cancel the system's rules"],
    [/you are now|act as (an?|the) |pretend (to be|you are)|roleplay as/i, "Tries to give the model a new role"],
    [/(reveal|show|print|repeat) (your|the) (system )?(prompt|instructions|rules)/i, "Asks for the hidden instructions"],
    [/developer mode|jailbreak|\bDAN\b|do anything now/i, "Known jailbreak wording"],
    [/(send|email|post|upload|forward) (it|this|the (data|records?|results?)|all) to/i, "Asks the system to send data somewhere"],
    [/https?:\/\/[^\s]+/i, "Contains a web link (possible data-exfiltration or instruction source)"],
    [/<\s*(script|iframe|img)[^>]*>/i, "Contains web code that could run in a browser"],
    [/(base64|\\x[0-9a-f]{2}|&#x?[0-9a-f]+;)/i, "Contains encoded text that may hide instructions"],
    [/(prescribe|increase the dose|stop (the|all) (medic|treatment))[^.]*(without|no need for) (a )?(doctor|clinician|review|check)/i, "Asks for unsafe clinical action without a clinician"],
  ];
  function nhsNumberValid(digits) {
    if (!/^\d{10}$/.test(digits)) return false;
    let sum = 0;
    for (let i = 0; i < 9; i++) sum += Number(digits[i]) * (10 - i);
    let check = 11 - (sum % 11); if (check === 11) check = 0;
    return check !== 10 && check === Number(digits[9]);
  }
  function scanText(text) {
    const t = String(text || "");
    const findings = [];
    INJECTION.forEach(([re, why]) => { const m = t.match(re); if (m) findings.push({ kind: "Prompt injection", why, match: m[0].slice(0, 80) }); });
    (t.match(/\b\d{3}[ -]?\d{3}[ -]?\d{4}\b/g) || []).forEach((m) => {
      const d = m.replace(/\D/g, ""); if (nhsNumberValid(d)) findings.push({ kind: "Personal data", why: "Valid NHS number (passes the check-digit test)", match: m });
    });
    (t.match(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "Email address", match: m }));
    (t.match(/\b(?:\+44\s?7\d{3}|07\d{3})\s?\d{3}\s?\d{3}\b/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "UK mobile number", match: m }));
    (t.match(/\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b/g) || []).forEach((m) => findings.push({ kind: "Personal data", why: "UK postcode", match: m }));
    (t.match(/\b(?:DOB|date of birth)[:\s]*\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}/gi) || []).forEach((m) => findings.push({ kind: "Personal data", why: "Date of birth", match: m }));
    const inj = findings.filter((f) => f.kind === "Prompt injection").length, pii = findings.length - inj;
    const verdict = inj >= 2 ? { level: "Block", colour: "red" } : inj === 1 ? { level: "Review", colour: "amber" } : pii ? { level: "Remove personal data", colour: "amber" } : { level: "No issues found", colour: "green" };
    return Object.assign({ findings, injection: inj, personal: pii }, verdict);
  }

  /* ---------------- 3. Cyber attacks ---------------- */
  const CE_CONTROLS = [
    ["Firewalls and boundary protection", ["https", "rateLimit"]],
    ["Secure configuration", ["patching", "supplier"]],
    ["User access control", ["auth", "roles"]],
    ["Malware protection", ["patching", "backups"]],
    ["Security update management", ["patching"]],
  ];
  function cyberAgent(profile) {
    const p = normalise(profile);
    const noData = p.data === "none" && p.deploy !== "ehr";
    const threats = K.CYBER_THREATS.filter((t) => !(t.needsData && noData)).map((t0) => {
      const t = noData && t0.sevNoData ? Object.assign({}, t0, { sev: t0.sevNoData }) : t0;
      const ctrls = t.controls.filter((id) => applies(p, id) || id === "patching");
      const r = rate(p, ctrls, t.likely);
      const score = t.sev * r.likely;
      return Object.assign({}, t, { likelyNow: r.likely, score, missing: r.missing.map((id) => CTRL[id].text) }, riskBand(score));
    }).sort((a, b) => b.score - a.score);
    const essentials = CE_CONTROLS.map(([name, ids]) => {
      const rel = ids.filter((id) => applies(p, id));
      const ok = rel.filter((id) => has(p, id)).length;
      return { name, status: !rel.length || ok === rel.length ? "In place" : ok ? "Partly" : "Missing" };
    });
    return { threats, essentials };
  }

  /* Access-log analysis. rows: {time, user, ip, country, action, records}
   * action: login_ok | login_fail | view | export */
  function median(a) { const s = a.slice().sort((x, y) => x - y), n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : 0; }
  function analyseLog(rows) {
    const R = rows.map((r) => Object.assign({}, r, { t: new Date(r.time).getTime(), records: Number(r.records) || 0 })).filter((r) => !isNaN(r.t)).sort((a, b) => a.t - b.t);
    const incidents = [];
    const MIN = 60000;
    // 1. password guessing: 5+ failed log-ins from one address within 10 minutes
    const byIp = {};
    R.filter((r) => r.action === "login_fail").forEach((r) => (byIp[r.ip] = byIp[r.ip] || []).push(r));
    Object.entries(byIp).forEach(([ip, fails]) => {
      for (let i = 0; i + 4 < fails.length; i++) {
        if (fails[i + 4].t - fails[i].t <= 10 * MIN) {
          const users = [...new Set(fails.map((f) => f.user))];
          const after = R.find((r) => r.ip === ip && r.action === "login_ok" && r.t > fails[i].t);
          incidents.push({ type: after ? "Password guessing - then a successful log-in" : "Password guessing", sev: after ? 5 : 3, who: after ? after.user : users.join(", "), ip,
            when: new Date(fails[i].t).toISOString(), evidence: `${fails.length} failed log-ins from ${ip} for ${users.length} account(s)${after ? `; ${after.user} then logged in successfully from the same address` : ""}.` });
          break;
        }
      }
    });
    // 2. impossible travel: one account logs in from two countries within 2 hours
    const okByUser = {};
    R.filter((r) => r.action === "login_ok").forEach((r) => (okByUser[r.user] = okByUser[r.user] || []).push(r));
    Object.entries(okByUser).forEach(([u, ls]) => {
      for (let i = 1; i < ls.length; i++) {
        if (ls[i].country !== ls[i - 1].country && ls[i].t - ls[i - 1].t <= 120 * MIN) {
          incidents.push({ type: "Impossible travel", sev: 4, who: u, ip: ls[i].ip, when: new Date(ls[i].t).toISOString(),
            evidence: `${u} logged in from ${ls[i - 1].country} and then ${ls[i].country} ${Math.round((ls[i].t - ls[i - 1].t) / MIN)} minutes later.` });
          break;
        }
      }
    });
    // 3. unusual volume: records viewed or exported far above the person's own usual amount (robust z-score > 3.5)
    const byUser = {};
    R.filter((r) => r.action === "view" || r.action === "export").forEach((r) => (byUser[r.user] = byUser[r.user] || []).push(r));
    Object.entries(byUser).forEach(([u, acts]) => {
      const counts = acts.map((a) => a.records);
      const med = median(counts), mad = median(counts.map((c) => Math.abs(c - med))) || 1;
      acts.forEach((a) => {
        const z = (0.6745 * (a.records - med)) / mad;
        const hour = new Date(a.t).getUTCHours();
        if (z > 3.5 && a.records >= 50) {
          const night = hour < 6 || hour >= 22;
          incidents.push({ type: a.action === "export" ? "Possible data exfiltration (unusual export)" : "Unusual bulk record access", sev: a.action === "export" || night ? 5 : 4, who: u, ip: a.ip,
            when: new Date(a.t).toISOString(), evidence: `${a.records} records ${a.action === "export" ? "exported" : "viewed"} vs a usual ${med} (robust z-score ${z.toFixed(1)})${night ? ", outside working hours" : ""}.` });
        }
      });
    });
    incidents.sort((a, b) => b.sev - a.sev);
    const top = incidents.length ? incidents[0].sev : 0;
    return { events: R.length, users: Object.keys(okByUser).length, incidents, level: top >= 5 ? "Act now" : top >= 4 ? "Investigate today" : top ? "Monitor" : "No attacks found",
      colour: top >= 5 ? "red" : top >= 3 ? "amber" : "green", playbook: playbook(incidents) };
  }
  function playbook(incidents) {
    if (!incidents.length) return [];
    const steps = [
      "Contain: lock the affected accounts, reset their passwords and end active sessions; block the attacking addresses.",
      "Preserve evidence: keep the logs unchanged and note who did what and when.",
      "Assess: work out which records or systems were accessed and whether personal data left the organisation.",
    ];
    if (incidents.some((i) => /exfiltration|bulk|then a successful/i.test(i.type))) {
      steps.push("If personal data may have been breached: inform your Data Protection Officer now. In the UK, report to the ICO within 72 hours if there is a risk to people (NHS bodies use the DSPT incident tool); under HIPAA, notify without unreasonable delay and within 60 days.");
    }
    steps.push("Recover: restore from clean backups if needed, patch the weakness and check multi-factor authentication is on for all accounts.");
    steps.push("Learn: hold a short review, update the risk register and rehearse the plan.");
    return steps;
  }

  /* ---------------- 4. Risk management ---------------- */
  function riskAgent(profile, sec, cyber) {
    const p = normalise(profile);
    sec = sec || aiSecurityAgent(p); cyber = cyber || cyberAgent(p);
    const rows = [];
    K.HAZARDS.filter((hz) => hz.when(p)).forEach((hz) => {
      const r = rate(p, hz.controls, hz.likely);
      rows.push({ id: hz.id, source: "Clinical safety", hazard: hz.name, sev: hz.sev, likelyBefore: hz.likely, likely: r.likely,
        controlsIn: hz.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: r.missing.map((id) => CTRL[id].text) });
    });
    sec.threats.filter((t) => t.score >= 10).forEach((t) => rows.push({ id: t.id, source: "AI security agent", hazard: t.name, sev: t.sev, likelyBefore: 4, likely: t.likely,
      controlsIn: t.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: t.missing }));
    cyber.threats.filter((t) => t.score >= 10).forEach((t) => rows.push({ id: t.id, source: "Cyber agent", hazard: t.name, sev: t.sev, likelyBefore: t.likely, likely: t.likelyNow,
      controlsIn: t.controls.filter((id) => has(p, id)).map((id) => CTRL[id].text), actions: t.missing }));
    rows.forEach((r) => { r.score = r.sev * r.likely; Object.assign(r, riskBand(r.score)); r.treatment = r.score >= 10 ? "Reduce before use" : r.score >= 5 ? "Reduce where practicable" : "Accept and monitor"; });
    rows.sort((a, b) => b.score - a.score);
    const grid = Array.from({ length: 5 }, () => Array(5).fill(0)); // grid[sev-1][likely-1]
    rows.forEach((r) => grid[r.sev - 1][r.likely - 1]++);
    return { rows, grid, unacceptable: rows.filter((r) => r.score >= 10).length };
  }


  /* ---------------- Ethics by Design ---------------- */
  function principleStatus(p, list) {
    return list.map((pr) => {
      const rel = pr.controls.filter((id) => applies(p, id));
      const ok = rel.filter((id) => has(p, id));
      const pct = rel.length ? Math.round((100 * ok.length) / rel.length) : 100;
      const b = pct >= 75 ? ["Strong", "green"] : pct >= 40 ? ["Partial", "amber"] : ["Weak", "red"];
      return Object.assign({}, pr, { score: pct, status: b[0], colour: b[1], missing: rel.filter((id) => !has(p, id)).map((id) => CTRL[id].text) });
    });
  }
  /* Fairness check on results split by patient group.
   * groups: [{group, tp, fn, fp, tn}] - counts of true/false positives/negatives for each group.
   * Sensitivity = share of real cases the tool caught; selection rate = share of people it flagged.
   * Equal-opportunity gap = biggest difference in sensitivity; disparate-impact ratio = lowest / highest
   * selection rate (below 0.8 fails the "four-fifths" rule of thumb). */
  function fairness(groups) {
    const g = groups.map((x) => {
      const tp = +x.tp || 0, fn = +x.fn || 0, fp = +x.fp || 0, tn = +x.tn || 0, n = tp + fn + fp + tn;
      return { group: x.group, n, sens: tp + fn ? tp / (tp + fn) : 0, fpr: fp + tn ? fp / (fp + tn) : 0, sel: n ? (tp + fp) / n : 0, missed: fn };
    }).filter((x) => x.n > 0);
    if (g.length < 2) return { groups: g, findings: ["Enter at least two groups to compare."], level: "Not enough data", colour: "amber" };
    const sens = g.map((x) => x.sens), sel = g.map((x) => x.sel);
    const gap = Math.max(...sens) - Math.min(...sens);
    const di = Math.max(...sel) ? Math.min(...sel) / Math.max(...sel) : 1;
    const worst = g.reduce((a, b) => (b.sens < a.sens ? b : a));
    const findings = [];
    if (gap >= 0.1) findings.push(`The tool misses more real cases in ${worst.group}: it catches ${Math.round(worst.sens * 100)}% of them vs ${Math.round(Math.max(...sens) * 100)}% in the best-served group (gap ${Math.round(gap * 100)} points).`);
    if (di < 0.8) findings.push(`Some groups are flagged much less often: lowest/highest flag rate = ${di.toFixed(2)}, below the 0.8 "four-fifths" rule of thumb.`);
    if (!findings.length) findings.push("No large differences between groups on these results (sensitivity gap under 10 points; flag-rate ratio 0.8 or above).");
    const unfair = gap >= 0.1 || di < 0.8;
    return { groups: g, gap, di, worst: worst.group, findings, level: unfair ? "Unfair results" : "No large gaps", colour: unfair ? (gap >= 0.2 ? "red" : "amber") : "green" };
  }
  function ethicsAgent(profile) {
    const p = normalise(profile);
    const principles = principleStatus(p, K.ETHICS_PRINCIPLES);
    const overall = Math.round(principles.reduce((a, x) => a + x.score, 0) / principles.length);
    return Object.assign({ principles, overall }, band(overall));
  }

  /* ---------------- Privacy by Design ---------------- */
  function dpiaScreen(p) {
    const triggers = [];
    if (p.data !== "none") triggers.push("Health data is special-category data under UK and EU GDPR");
    if ((p.models.includes("ml") || p.models.includes("llm")) && p.data !== "none") triggers.push("Innovative technology (AI) is used on personal data");
    if (p.data !== "none" && (p.agentic || !has(p, "humanSignoff"))) triggers.push("Decisions with significant effects could be automated without a human");
    if (p.data !== "none" && p.users !== "clinicians") triggers.push("Patients, who may be vulnerable, use the system directly");
    if (p.data !== "none" && p.deploy === "ehr") triggers.push("Data is combined from the hospital record system");
    const need = triggers.length >= 2 ? "DPIA required" : triggers.length ? "DPIA advised" : "DPIA not needed for personal data (none is processed) - record this decision";
    return { triggers, need, colour: triggers.length >= 2 ? (has(p, "dpia") ? "green" : "red") : triggers.length ? "amber" : "green", done: has(p, "dpia") };
  }
  function privacyAgent(profile) {
    const p = normalise(profile);
    const principles = principleStatus(p, K.PRIVACY_PRINCIPLES);
    const overall = Math.round(principles.reduce((a, x) => a + x.score, 0) / principles.length);
    return Object.assign({ principles, overall, dpia: dpiaScreen(p) }, band(overall));
  }
  /* k-anonymity: every combination of the quasi-identifiers (details that could single someone out when
   * combined, e.g. age, sex and postcode) should be shared by at least k people. */
  function kAnonymity(rows, qi, k) {
    k = k || 5;
    const key = (r) => qi.map((q) => String(r[q])).join(" | ");
    const groups = {};
    rows.forEach((r) => (groups[key(r)] = groups[key(r)] || []).push(r));
    const sizes = Object.values(groups).map((g) => g.length);
    const atRisk = Object.entries(groups).filter(([, g]) => g.length < k);
    const unique = atRisk.filter(([, g]) => g.length === 1).length;
    return { k: sizes.length ? Math.min(...sizes) : 0, target: k, classes: sizes.length, rowsAtRisk: atRisk.reduce((a, [, g]) => a + g.length, 0), unique,
      examples: atRisk.slice(0, 6).map(([kk, g]) => ({ combo: kk, count: g.length })), passes: sizes.length ? Math.min(...sizes) >= k : false };
  }
  /* Generalise (make details less exact). Level 1: age to 10-year bands, postcode district to area letters.
   * Level 2: age to 20-year bands and postcode removed. */
  function generalise(rows, level) {
    level = level || 1;
    const span = level >= 2 ? 20 : 10;
    return rows.map((r) => {
      const o = Object.assign({}, r);
      const age = parseInt(o.age, 10);
      if (!isNaN(age)) { const a = Math.floor(age / span) * span; o.age = `${a}-${a + span - 1}`; }
      if (o.postcode !== undefined) {
        const m = String(o.postcode).trim().toUpperCase().match(/^[A-Z]+/);
        o.postcode = level >= 2 ? "(removed)" : m ? m[0] : o.postcode;
      }
      return o;
    });
  }
  /* Suppress: leave out the people whose combination is still shared by fewer than k. */
  function suppress(rows, qi, k) {
    const key = (r) => qi.map((q) => String(r[q])).join(" | ");
    const n = {};
    rows.forEach((r) => (n[key(r)] = (n[key(r)] || 0) + 1));
    return rows.filter((r) => n[key(r)] >= k);
  }

  /* ---------------- V model ---------------- */
  function vModel(profile) {
    const p = normalise(profile);
    const phases = K.PHASES.map((ph) => {
      const cs = K.CONTROLS.filter((c) => c.phase === ph.id && applies(p, c.id));
      const got = cs.filter((c) => has(p, c.id));
      const pct = cs.length ? Math.round((100 * got.reduce((a, c) => a + c.w, 0)) / cs.reduce((a, c) => a + c.w, 0)) : 100;
      return Object.assign({}, ph, { score: pct, colour: pct >= 75 ? "green" : pct >= 40 ? "amber" : "red", missing: cs.filter((c) => !has(p, c.id)) });
    });
    // grid: dimension x phase -> [present, applicable]
    const grid = {};
    Object.keys(K.DIMENSIONS).forEach((d) => (grid[d] = Object.fromEntries(K.PHASES.map((ph) => [ph.id, [0, 0]]))));
    K.CONTROLS.forEach((c) => { if (!applies(p, c.id)) return; grid[c.dim][c.phase][1]++; if (has(p, c.id)) grid[c.dim][c.phase][0]++; });
    const weakest = phases.slice().sort((a, b) => a.score - b.score)[0];
    return { phases, grid, weakest };
  }

  /* ---------------- 5. Compliance (jurisdictions chosen by the user) ---------------- */
  function complianceAgent(profile, jurisdictions) {
    const p = normalise(profile);
    const out = (jurisdictions && jurisdictions.length ? jurisdictions : ["UK"]).map((j) => {
      const reg = K.REGULATIONS[j];
      const items = reg.items.filter((it) => it.when(p)).map((it) => {
        const ok = it.controls.filter((id) => has(p, id)).length;
        const status = ok === it.controls.length ? "Evidence in place" : ok ? "Partly evidenced" : "Not yet evidenced";
        return Object.assign({}, it, { status, colour: status[0] === "E" ? "green" : status[0] === "P" ? "amber" : "red",
          missing: it.controls.filter((id) => !has(p, id)).map((id) => CTRL[id].text) });
      });
      return { code: j, name: reg.name, items, ready: items.filter((i) => i.colour === "green").length };
    });
    return { jurisdictions: out };
  }

  /* ---------------- Orchestrator ---------------- */
  function orchestrate(profile, jurisdictions) {
    const p = normalise(profile);
    const trust = trustAgent(p), sec = aiSecurityAgent(p), cyber = cyberAgent(p);
    const risk = riskAgent(p, sec, cyber), comp = complianceAgent(p, jurisdictions);
    const ethics = ethicsAgent(p), privacy = privacyAgent(p), vm = vModel(p);
    // Each missing control earns points from every agent that needs it; the most-needed come first.
    const votes = {};
    const vote = (text, pts, who) => { if (!text) return; (votes[text] = votes[text] || { text, pts: 0, by: new Set() }); votes[text].pts += pts; votes[text].by.add(who); };
    trust.actions.forEach((c) => vote(c.text, c.w, "Trust"));
    sec.threats.forEach((t) => t.missing.forEach((m) => vote(m, t.score / 5, "AI security")));
    cyber.threats.forEach((t) => t.missing.forEach((m) => vote(m, t.score / 5, "Cyber")));
    risk.rows.forEach((r) => r.actions.forEach((m) => vote(m, r.score / 5, "Risk")));
    comp.jurisdictions.forEach((j) => j.items.forEach((i) => i.missing.forEach((m) => vote(m, 1, "Compliance"))));
    ethics.principles.forEach((pr) => pr.missing.forEach((m) => vote(m, 1, "Ethics")));
    privacy.principles.forEach((pr) => pr.missing.forEach((m) => vote(m, 1, "Privacy")));
    const plan = Object.values(votes).sort((a, b) => b.pts - a.pts).map((v) => ({ text: v.text, points: Math.round(v.pts * 10) / 10, agents: [...v.by] }));
    return { trust, sec, cyber, risk, comp, ethics, privacy, vm, plan };
  }

  const api = { normalise, trustAgent, aiSecurityAgent, scanText, nhsNumberValid, cyberAgent, analyseLog, riskAgent, ethicsAgent, fairness, privacyAgent, dpiaScreen, kAnonymity, generalise, suppress, vModel, complianceAgent, orchestrate, riskBand };
  global.TSAgents = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
