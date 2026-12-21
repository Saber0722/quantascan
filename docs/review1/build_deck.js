// Builds docs/review1/QuantaScan_Review1.pptx
// Run:  NODE_PATH=<dir with pptxgenjs> node docs/review1/build_deck.js
const path = require("path");
const pptxgen = require("pptxgenjs");
const { applyTheme } = require(process.env.APPLY_THEME);

const HERE = __dirname;
const SHOT = (f) => path.join(HERE, "shots", f);
const OUT = process.env.DECK_OUT || path.join(HERE, "QuantaScan_Review1.pptx");

const THEME = {
  name: "QuantaScan",
  headFontFace: "Calibri",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "0E1A2B", // ink navy
    lt1: "FFFFFF",
    dk2: "1F3A5F",
    lt2: "EEF2F7", // card tint
    accent1: "0FA3B1", // teal
    accent2: "E4572E", // coral: vulnerable / alert
    accent3: "F2A541", // amber
    accent4: "5B6C8F", // slate
    accent5: "3A86FF",
    accent6: "8D99AE",
    hlink: "0FA3B1",
    folHlink: "5B6C8F",
  },
};
const HEX = THEME.colors;
const MUTED = "5B6C8F";

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
pres.title = "QuantaScan: Capstone II Review I";
pres.author = "Aakash Chilakamarri, Hansika Rao R";
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
const C = pres.SchemeColor;

// ---------------------------------------------------------------- layouts
pres.defineSlideMaster({
  title: "TITLE_DARK",
  background: { color: C.text1 },
  objects: [],
});
pres.defineSlideMaster({
  title: "CONTENT",
  background: { color: C.background1 },
  margin: [0.5, 0.6, 0.6, 0.6],
  objects: [
    {
      placeholder: {
        options: {
          name: "title",
          type: "title",
          x: 0.6,
          y: 0.35,
          w: 12.1,
          h: 0.85,
          fontSize: 32,
          bold: true,
          color: C.text1,
          valign: "middle",
          margin: 0,
        },
        text: "",
      },
    },
    {
      text: {
        text: "QuantaScan · Capstone Project II · Review I",
        options: { x: 0.6, y: 7.05, w: 6, h: 0.3, fontSize: 10, color: C.accent4, margin: 0 },
      },
    },
  ],
  slideNumber: { x: 12.2, y: 7.05, w: 0.5, h: 0.3, fontSize: 10, color: C.accent4, align: "right" },
});

let sectionName = null;
function section(title) {
  pres.addSection({ title });
  sectionName = title;
}
function content(title, notes) {
  const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: sectionName });
  s.addText(title, { placeholder: "title" });
  if (notes) s.addNotes(notes);
  return s;
}
function card(s, x, y, w, h, name, fill) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, {
    x, y, w, h, rectRadius: 0.08,
    fill: { color: fill || C.background2 }, line: { color: fill || C.background2 },
    objectName: name,
  });
}
function numDot(s, x, y, n, color, name) {
  s.addShape(pres.shapes.OVAL, {
    x, y, w: 0.42, h: 0.42, fill: { color: color || C.accent1 }, line: { color: color || C.accent1 },
    objectName: name + " dot",
  });
  s.addText(String(n), {
    x, y, w: 0.42, h: 0.42, isTextBox: true, align: "center", valign: "middle",
    fontSize: 14, bold: true, color: C.background1, margin: 0, objectName: name + " num",
  });
}
function shot(s, file, x, y, w, name) {
  const h = (w * 720) / 1280;
  s.addImage({
    path: SHOT(file), x, y, w, h, objectName: name, altText: name,
    shadow: { type: "outer", color: "0E1A2B", opacity: 0.25, blur: 6, offset: 2, angle: 90 },
  });
  return h;
}

// ---------------------------------------------------------------- 1. Title
section("Introduction");
{
  const s = pres.addSlide({ masterName: "TITLE_DARK", sectionTitle: sectionName });
  s.addText("CAPSTONE PROJECT II  ·  REVIEW I", {
    x: 0.7, y: 0.9, w: 6.2, h: 0.4, isTextBox: true, fontSize: 14, bold: true,
    color: C.accent1, charSpacing: 2, margin: 0,
  });
  s.addText("QuantaScan", {
    x: 0.7, y: 1.4, w: 6.2, h: 1.1, isTextBox: true, fontSize: 60, bold: true,
    color: C.background1, margin: 0,
  });
  s.addText(
    "LLM-augmented discovery and quantum-risk prioritisation of vulnerable cryptography for post-quantum migration",
    { x: 0.7, y: 2.6, w: 6.0, h: 1.2, isTextBox: true, fontSize: 20, color: "CFD8E6", margin: 0 }
  );
  s.addText(
    [
      { text: "Aakash Chilakamarri", options: { bold: true, color: C.background1, breakLine: true } },
      { text: "23WU0102004", options: { color: "AFC0D6", breakLine: true } },
      { text: "Hansika Rao R", options: { bold: true, color: C.background1, breakLine: true } },
      { text: "23WU0102065", options: { color: "AFC0D6" } },
    ],
    { x: 0.7, y: 4.3, w: 3.2, h: 1.4, isTextBox: true, fontSize: 16, margin: 0, paraSpaceAfter: 2 }
  );
  s.addText(
    [
      { text: "B.Tech (AI & ML) · School of Technology", options: { breakLine: true } },
      { text: "Woxsen University", options: { breakLine: true } },
      { text: "Domain: AI/ML × Cybersecurity" },
    ],
    { x: 0.7, y: 6.0, w: 6.0, h: 0.9, isTextBox: true, fontSize: 13, color: "AFC0D6", margin: 0 }
  );
  shot(s, "scan_overview.jpg", 7.2, 1.55, 5.6, "Dashboard overview screenshot");
  s.addText("Live dashboard · scan of the demo payments service", {
    x: 7.2, y: 4.85, w: 5.6, h: 0.3, isTextBox: true, fontSize: 11, color: "AFC0D6", margin: 0,
  });
  s.addNotes(
    "QuantaScan finds quantum-vulnerable cryptography in a codebase, separates real use from noise with a local LLM, and shows how exposed each finding is. Everything runs locally."
  );
}

// ---------------------------------------------------------------- 2. Problem
{
  const s = content(
    "Shor's algorithm will break the cryptography finance runs on",
    "Problem identification. Public-key crypto (RSA, ECC, DH) is broken by Shor's algorithm. NIST IR 8547 sets the deadlines. Migration needs an inventory, and today's pattern-matching scanners bury teams in false positives."
  );
  const pts = [
    ["Everything depends on it", "RSA, ECC and Diffie-Hellman protect banking, payments and identity. A large quantum computer running Shor's algorithm breaks all three."],
    ["The attack has already started", "\u201CHarvest now, decrypt later\u201D: traffic captured today is decrypted once that computer exists."],
    ["You cannot migrate what you cannot find", "41% of organisations name lack of cryptographic visibility as their top barrier (Entrust/Ponemon, 2026)."],
    ["Existing scanners are noisy", "Pattern matching flags comments, tests and non-security uses, and does not rank findings by exposure."],
  ];
  pts.forEach(([h, b], i) => {
    const y = 1.5 + i * 1.32;
    numDot(s, 0.6, y + 0.05, i + 1, i === 3 ? C.accent2 : C.accent1, "Point " + (i + 1));
    s.addText(h, { x: 1.2, y, w: 6.3, h: 0.4, isTextBox: true, fontSize: 18, bold: true, color: C.text1, margin: 0 });
    s.addText(b, { x: 1.2, y: y + 0.42, w: 6.3, h: 0.75, isTextBox: true, fontSize: 14, color: C.text2, margin: 0, valign: "top" });
  });
  const stats = [
    ["2030", "NIST deprecates 112-bit RSA and elliptic-curve algorithms", C.accent3],
    ["2035", "All quantum-vulnerable public-key algorithms disallowed", C.accent2],
    ["49.5%", "Precision of a published regex scanner on its own hand-labelled findings", C.accent4],
  ];
  stats.forEach(([n, l, col], i) => {
    const y = 1.5 + i * 1.75;
    card(s, 8.1, y, 4.6, 1.5, "Stat " + n);
    s.addText(n, { x: 8.35, y: y + 0.1, w: 1.9, h: 1.3, isTextBox: true, fontSize: 40, bold: true, color: col, valign: "middle", margin: 0 });
    s.addText(l, { x: 10.3, y: y + 0.1, w: 2.25, h: 1.3, isTextBox: true, fontSize: 13, color: C.text1, valign: "middle", margin: 0 });
  });
  s.addText("Sources: NIST IR 8547 ipd (2024), Table 2 and 4; baseline: arXiv 2604.00560, our 481-row held-out split", {
    x: 8.1, y: 6.65, w: 4.6, h: 0.3, isTextBox: true, fontSize: 10, color: C.accent4, margin: 0,
  });
}

// ---------------------------------------------------------------- 3. Objectives & novelty
{
  const s = content(
    "Objectives and what is new",
    "O1 done; O2 met on the held-out split with the few-shot classifier (precision and recall 0.954); O3 and O4 are Phase 3. Novelty: hybrid rules + local LLM, call-graph exposure, NIST-cited guidance, fully local."
  );
  const objs = [
    ["O1", "Discovery engine", "≥15 vulnerable classes in Python, Java, Go code, configs, certificates and dependencies", "Done · 21 classes", C.accent1],
    ["O2", "LLM context classifier", "Precision ≥90% and recall ≥95% on a public labelled benchmark (baseline 72%)", "Met · P 0.954 · R 0.954", C.accent1],
    ["O3", "Quantum-risk score", "Mosca's inequality: shelf-life, exposure, effort; validate on ≥5 fintech repos", "Phase 3", C.accent4],
    ["O4", "CBOM and reports", "CycloneDX CBOM; every finding mapped to ML-KEM, ML-DSA or SLH-DSA", "Mapping done · CBOM Phase 3", C.accent4],
  ];
  const w = 2.9, gap = 0.17;
  objs.forEach(([id, h, b, st, col], i) => {
    const x = 0.6 + i * (w + gap);
    card(s, x, 1.45, w, 2.55, id + " card");
    s.addText(id, { x: x + 0.2, y: 1.6, w: 0.8, h: 0.4, isTextBox: true, fontSize: 18, bold: true, color: C.accent1, margin: 0 });
    s.addText(h, { x: x + 0.2, y: 2.0, w: w - 0.4, h: 0.4, isTextBox: true, fontSize: 16, bold: true, color: C.text1, margin: 0 });
    s.addText(b, { x: x + 0.2, y: 2.42, w: w - 0.4, h: 0.95, isTextBox: true, fontSize: 12, color: C.text2, margin: 0, valign: "top" });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, {
      x: x + 0.2, y: 3.45, w: w - 0.4, h: 0.38, rectRadius: 0.08, fill: { color: col }, line: { color: col },
      objectName: id + " status",
    });
    s.addText(st, { x: x + 0.2, y: 3.45, w: w - 0.4, h: 0.38, isTextBox: true, fontSize: 12, bold: true, color: C.background1, align: "center", valign: "middle", margin: 0 });
  });
  s.addText("What is new", { x: 0.6, y: 4.3, w: 6, h: 0.4, isTextBox: true, fontSize: 20, bold: true, color: C.text1, margin: 0 });
  const nov = [
    ["Hybrid classifier", "Deterministic rules handle tests and comments; a local LLM judges only what needs judgement."],
    ["Exposure from a real call graph", "CodeQL tells handler-reachable crypto apart from dead code."],
    ["NIST-grounded guidance", "Each finding cites retrieved passages of FIPS 203/204/205 and IR 8547."],
    ["Fully local", "Open-weight models via Ollama: source code never leaves the machine."],
  ];
  nov.forEach(([h, b], i) => {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 0.6 + col * 6.15, y = 4.85 + row * 1.0;
    numDot(s, x, y + 0.04, i + 1, C.accent1, "Novelty " + (i + 1));
    s.addText([
      { text: h + "  ", options: { bold: true, color: C.text1 } },
      { text: b, options: { color: C.text2 } },
    ], { x: x + 0.6, y, w: 5.4, h: 0.85, isTextBox: true, fontSize: 14, margin: 0, valign: "top" });
  });
}

// ---------------------------------------------------------------- 4. Process flow
section("Method");
{
  const s = content(
    "Process flow",
    "Walk left to right. Discovery produces candidates from code and artefacts; CodeQL adds exposure; the classifier filters noise; retrieval attaches NIST guidance; output goes to JSON, CLI and dashboard. Phase 3 adds the Mosca score and CBOM."
  );
  const nodes = [
    ["Repository", "Code · configs · certificates · dependency manifests", C.accent4],
    ["1  Discovery", "Semgrep (54 rules) · config, X.509 and manifest parsers", C.accent1],
    ["2  Reachability", "CodeQL call graph · BFS from entry points", C.accent1],
    ["3  Context classifier", "Test-path & lexical rules → qwen3:8b + 4 retrieved examples", C.accent1],
    ["4  NIST guidance", "nomic-embed-text + ChromaDB over FIPS 203/204/205, IR 8547", C.accent1],
    ["Report", "JSON · CLI table · Streamlit dashboard", C.accent4],
  ];
  const w = 1.78, gap = 0.29, y = 1.65, h = 1.95;
  nodes.forEach(([t, b, col], i) => {
    const x = 0.6 + i * (w + gap);
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, {
      x, y, w, h, rectRadius: 0.1, fill: { color: i === 0 || i === 5 ? C.background2 : C.background1 },
      line: { color: col, width: 1.5 }, objectName: "Flow node " + i,
    });
    s.addText(t, { x: x + 0.12, y: y + 0.15, w: w - 0.24, h: 0.6, isTextBox: true, fontSize: 15, bold: true, color: C.text1, margin: 0, valign: "top" });
    s.addText(b, { x: x + 0.12, y: y + 0.8, w: w - 0.24, h: 1.4, isTextBox: true, fontSize: 12, color: C.text2, margin: 0, valign: "top" });
    if (i < nodes.length - 1) {
      s.addShape(pres.shapes.RIGHT_ARROW, {
        x: x + w + 0.03, y: y + h / 2 - 0.12, w: 0.23, h: 0.24,
        fill: { color: C.accent1 }, line: { color: C.accent1 }, objectName: "Arrow " + i,
      });
    }
  });
  // Phase 3 lane
  s.addText("Phase 3", { x: 0.6, y: 4.0, w: 2, h: 0.35, isTextBox: true, fontSize: 14, bold: true, color: C.accent4, margin: 0 });
  const p3 = [
    ["Mosca risk score", "x + y > z: data shelf-life + migration time vs years to a quantum computer, weighted by exposure"],
    ["CycloneDX CBOM", "Cryptographic bill of materials + per-repo migration report"],
    ["CI integration", "GitHub Action that fails builds on new high-risk crypto"],
  ];
  p3.forEach(([t, b], i) => {
    const x = 0.6 + i * 4.1;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, {
      x, y: 4.45, w: 3.9, h: 1.15, rectRadius: 0.08, fill: { color: C.background1 },
      line: { color: C.accent6, width: 1, dashType: "dash" }, objectName: "Phase 3 " + t,
    });
    s.addText(t, { x: x + 0.15, y: 4.53, w: 3.6, h: 0.35, isTextBox: true, fontSize: 14, bold: true, color: C.text1, margin: 0 });
    s.addText(b, { x: x + 0.15, y: 4.9, w: 3.6, h: 0.65, isTextBox: true, fontSize: 12, color: C.text2, margin: 0, valign: "top" });
  });
  s.addText([
    { text: "Every finding carries: ", options: { bold: true, color: C.text1 } },
    { text: "class · algorithm & key size · severity · verdict with rationale · exposure · NIST replacement with citations", options: { color: C.text2 } },
  ], { x: 0.6, y: 5.95, w: 12.1, h: 0.4, isTextBox: true, fontSize: 14, margin: 0 });
}

// ---------------------------------------------------------------- 5. How it works now
{
  const s = content(
    "How it works today: one command, four stages",
    "Demo target: a fictional polyglot payments service built for testing. One command runs all stages; the dashboard runs the same pipeline."
  );
  card(s, 0.6, 1.45, 6.0, 1.0, "Command card", C.text1);
  s.addText("quantascan scan demo/payments-service \\\n    --classify --reach --guidance", {
    x: 0.8, y: 1.5, w: 5.7, h: 0.9, isTextBox: true, fontFace: "Courier New", fontSize: 14,
    color: "D7F5F7", margin: 0, valign: "middle",
  });
  const steps = [
    ["Discovery", "26 findings: 13 in code, 8 in configs (nginx, sshd, YAML), 1 certificate, 4 dependency manifests"],
    ["Reachability", "CodeQL builds Python, Java and Go call graphs in parallel"],
    ["Classifier", "Rules settle tests and comments; qwen3:8b, shown the 4 most similar labelled examples, labels the rest with a reason"],
    ["Guidance", "Each class is matched to its PQC replacement and cited NIST pages"],
  ];
  steps.forEach(([h, b], i) => {
    const y = 2.75 + i * 0.95;
    numDot(s, 0.6, y, i + 1, C.accent1, "Stage " + (i + 1));
    s.addText([
      { text: h + "  ", options: { bold: true, color: C.text1 } },
      { text: b, options: { color: C.text2 } },
    ], { x: 1.2, y: y - 0.04, w: 5.4, h: 0.85, isTextBox: true, fontSize: 14, margin: 0, valign: "top" });
  });
  const stats = [
    ["26", "findings across code, configs, certificate and dependencies", C.text1],
    ["9", "reachable from a request handler or main()", C.accent2],
    ["2", "filtered by the classifier (test key, MD5 cache key)", C.accent1],
    ["2", "dead code: 3DES and DES with no caller", C.accent4],
  ];
  stats.forEach(([n, l, col], i) => {
    const x = 7.0 + (i % 2) * 2.9, y = 1.45 + Math.floor(i / 2) * 1.85;
    card(s, x, y, 2.75, 1.65, "Demo stat " + i);
    s.addText(n, { x: x + 0.2, y: y + 0.1, w: 2.4, h: 0.75, isTextBox: true, fontSize: 40, bold: true, color: col, margin: 0 });
    s.addText(l, { x: x + 0.2, y: y + 0.85, w: 2.4, h: 0.7, isTextBox: true, fontSize: 12, color: C.text2, margin: 0, valign: "top" });
  });
  card(s, 7.0, 5.25, 5.65, 1.45, "Quote card");
  s.addText([
    { text: "app/cache.py:6  ·  hashlib.md5(url)", options: { fontFace: "Courier New", fontSize: 12, color: C.text2, breakLine: true } },
    { text: "\u201CThe MD5 hash is used to generate a cache key, not for security purposes.\u201D", options: { italic: true, fontSize: 15, color: C.text1, breakLine: true } },
    { text: "qwen3:8b → Non-security use (FP-Safe)", options: { fontSize: 12, bold: true, color: C.accent1 } },
  ], { x: 7.2, y: 5.33, w: 5.3, h: 1.3, isTextBox: true, margin: 0, valign: "middle", paraSpaceAfter: 3 });
}

// ---------------------------------------------------------------- 6. Algorithms & models
{
  const s = content(
    "Algorithms and models",
    "Each stage uses the cheapest technique that works: AST matching and parsers for discovery, deterministic rules first, a local LLM only for judgement, dense retrieval for NIST grounding, a CodeQL call graph for exposure."
  );
  const hdr = (t) => ({ text: t, options: { bold: true, color: C.background1, fill: { color: C.text1 } } });
  const rows = [
    [hdr("Stage"), hdr("Technique"), hdr("Model / tool")],
    ["Code discovery", "AST pattern matching with constant propagation; 54 rules over 21 classes", "Semgrep 1.190"],
    ["Artefact discovery", "Parsers for TLS/SSH/IPsec configs, PEM/DER/SSH keys, Maven, Gradle, pip, go.mod", "Python cryptography"],
    ["Test & comment rules", "Path heuristics; tokenizer-based lexical role (comment, docstring, import, code)", "Python tokenize + brace scanner"],
    ["Context classifier", "Retrieval-augmented few-shot (4 nearest labelled examples), decision procedure, JSON-schema output, temperature 0", "qwen3:8b (4-bit, Ollama); qwen2.5-coder:7b compared"],
    ["Retrieval (RAG)", "Dense retrieval, cosine k-NN: few-shot examples for the classifier, NIST passages for guidance", "nomic-embed-text (768-d) + ChromaDB"],
    ["Reachability", "Call graph from custom QL queries; breadth-first search from entry points", "CodeQL 2.27"],
    ["Risk score (Phase 3)", "Mosca's inequality x + y > z, weighted by exposure and data sensitivity", "—"],
  ];
  s.addTable(rows, {
    x: 0.6, y: 1.45, w: 12.1, colW: [2.4, 6.0, 3.7], fontSize: 13, color: C.text1,
    border: { type: "solid", pt: 0.75, color: "D5DCE6" }, fill: { color: C.background1 },
    valign: "middle", rowH: 0.62, margin: [0.05, 0.12, 0.05, 0.12], objectName: "Algorithms table",
  });
  s.addText("All models run locally on an 8 GB laptop GPU (RTX 4060) at ≈2.5 s per classified finding.", {
    x: 0.6, y: 6.6, w: 12.1, h: 0.35, isTextBox: true, fontSize: 12, color: C.accent4, margin: 0,
  });
}

// ---------------------------------------------------------------- 7. Dataset
section("Evaluation");
{
  const s = content(
    "Datasets",
    "Main benchmark: the hand labels released with the baseline paper. Their forks are gone, so we pinned the upstream repos before the paper's cut-off and relocated every row: 651 of 651 found. Dev split for prompt design only; test split held out."
  );
  const items = [
    ["quantum-safe-auditor (arXiv 2604.00560, MIT)", "602 hand-labelled candidates from the baseline's regex scanner + 49 bc-java spot-check rows = 651. Five upstream repos pinned before 31 Mar 2026; all 651 rows relocated."],
    ["Split (stratified by label × repo, seed 42)", "Dev 170 rows: prompt design and the few-shot example pool. Test 481 rows: held out, reported once."],
    ["shorbreak (Apache-2.0)", "74 in-scope labels across code, configs, certificates and manifests: detection recall."],
    ["Own fixtures and NIST corpus", "115 labelled lines covering all 21 classes with negatives; FIPS 203/204/205 + IR 8547 → 513 retrieval chunks."],
  ];
  items.forEach(([h, b], i) => {
    const y = 1.45 + i * 1.32;
    numDot(s, 0.6, y + 0.02, i + 1, C.accent1, "Dataset " + (i + 1));
    s.addText(h, { x: 1.2, y, w: 5.6, h: 0.4, isTextBox: true, fontSize: 15, bold: true, color: C.text1, margin: 0 });
    s.addText(b, { x: 1.2, y: y + 0.4, w: 5.6, h: 0.85, isTextBox: true, fontSize: 13, color: C.text2, margin: 0, valign: "top" });
  });
  s.addChart(pres.charts.BAR, [
    { name: "Dev (170)", labels: ["Genuine (TP)", "Test code", "Not real use", "Non-security"], values: [105, 38, 26, 1] },
    { name: "Test (481)", labels: ["Genuine (TP)", "Test code", "Not real use", "Non-security"], values: [238, 150, 88, 5] },
  ], {
    x: 7.2, y: 1.4, w: 5.5, h: 5.0, barDir: "col", barGrouping: "clustered", barGapWidthPct: 60,
    chartColors: [HEX.accent4, HEX.accent1],
    showTitle: true, title: "Label distribution by split", titleFontSize: 14, titleColor: HEX.dk1, titleFontFace: "+mn-lt",
    showLegend: true, legendPos: "b", legendFontSize: 12, legendFontFace: "+mn-lt", legendColor: HEX.dk1,
    showValue: true, dataLabelPosition: "outEnd", dataLabelFontSize: 11, dataLabelColor: HEX.dk1, dataLabelFontFace: "+mn-lt",
    catAxisLabelColor: MUTED, valAxisLabelColor: MUTED, catAxisLabelFontSize: 11, valAxisLabelFontSize: 10,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt",
    valGridLine: { color: "E3E8EF", size: 0.5 }, catGridLine: { style: "none" },
    objectName: "Label distribution chart",
  });
}

// ---------------------------------------------------------------- 8. Evaluation method
{
  const s = content(
    "How it is evaluated and verified",
    "Like-for-like: we filter exactly the candidates the baseline raised, so precision is directly comparable. Recall is relative to the baseline's genuine findings. Macro-F1 checks the four-way labels. NIST grounding is verified by citation."
  );
  s.addText("Metrics", { x: 0.6, y: 1.45, w: 5.8, h: 0.4, isTextBox: true, fontSize: 20, bold: true, color: C.text1, margin: 0 });
  const m = [
    ["Precision", "genuine findings kept ÷ all findings kept"],
    ["Recall", "genuine findings kept ÷ all genuine findings"],
    ["F1", "2 · P · R ÷ (P + R)"],
    ["4-class macro-F1", "mean F1 over Genuine, Not real use, Non-security use, Test code"],
    ["95% CI", "bootstrap, 2,000 resamples of the test split"],
    ["Latency", "seconds per classified finding on the local GPU"],
  ];
  m.forEach(([h, b], i) => {
    const y = 1.95 + i * 0.75;
    card(s, 0.6, y, 5.8, 0.65, "Metric " + h);
    s.addText(h, { x: 0.8, y, w: 1.9, h: 0.65, isTextBox: true, fontSize: 14, bold: true, color: C.accent1, valign: "middle", margin: 0 });
    s.addText(b, { x: 2.7, y, w: 3.6, h: 0.65, isTextBox: true, fontSize: 13, color: C.text1, valign: "middle", margin: 0 });
  });
  s.addText("Verification", { x: 6.9, y: 1.45, w: 5.8, h: 0.4, isTextBox: true, fontSize: 20, bold: true, color: C.text1, margin: 0 });
  const v = [
    ["Like-for-like", "the baseline's own candidates, so precision is directly comparable"],
    ["No test-set tuning", "prompts designed on dev only; test split reported once"],
    ["NIST alignment", "replacements map to FIPS 203 ML-KEM, 204 ML-DSA, 205 SLH-DSA; deadlines from IR 8547; each finding cites retrieved pages"],
    ["Detection checks", "115/115 fixture labels; shorbreak recall 1.000, precision 1.000"],
    ["86 automated tests", "rules, lexer, call graph, CodeQL end-to-end in 3 languages"],
    ["Reproducible", "temperature 0, fixed seed, pinned commits, cached predictions"],
  ];
  v.forEach(([h, b], i) => {
    const y = 1.95 + i * 0.75;
    s.addShape(pres.shapes.OVAL, { x: 6.9, y: y + 0.17, w: 0.3, h: 0.3, fill: { color: C.accent1 }, line: { color: C.accent1 }, objectName: "Check " + i });
    s.addText("✓", { x: 6.9, y: y + 0.17, w: 0.3, h: 0.3, isTextBox: true, fontSize: 12, bold: true, color: C.background1, align: "center", valign: "middle", margin: 0 });
    s.addText([
      { text: h + "  ", options: { bold: true, color: C.text1 } },
      { text: b, options: { color: C.text2 } },
    ], { x: 7.35, y, w: 5.35, h: 0.7, isTextBox: true, fontSize: 13, margin: 0, valign: "middle" });
  });
}

// ---------------------------------------------------------------- 9. Results
{
  const s = content(
    "Results on the held-out test split (481 rows)",
    "The default pipeline (rules, then qwen3:8b shown its 4 most similar labelled dev examples) reaches precision and recall 0.954 on the held-out split, meeting both O2 targets. Zero-shot it was 0.956 / 0.908: the examples teach the annotators' conventions, e.g. that imports count as genuine. Rules alone score well on binary F1; the LLM adds the four-way view, especially non-security use. NIST passages in the prompt did not help. qwen3:8b alone had 34 malformed answers kept as genuine; that parser issue is now fixed."
  );
  const labels = ["Baseline (regex)", "Rules only", "Default: rules → qwen3:8b + 4 examples", "Rules → qwen3:8b, zero-shot", "Rules → qwen2.5-coder:7b + 4 examples", "qwen3:8b alone*"];
  s.addChart(pres.charts.BAR, [
    { name: "Precision", labels, values: [0.495, 0.940, 0.954, 0.956, 0.966, 0.646] },
    { name: "Recall", labels, values: [1.0, 0.983, 0.954, 0.908, 0.840, 0.920] },
  ], {
    x: 0.6, y: 1.4, w: 7.4, h: 5.2, barDir: "bar", barGrouping: "clustered", barGapWidthPct: 55,
    chartColors: [HEX.accent1, HEX.accent3],
    catAxisOrientation: "maxMin", valAxisMinVal: 0, valAxisMaxVal: 1.1, valAxisMajorUnit: 0.2, valAxisLabelFormatCode: "0.0",
    showLegend: true, legendPos: "t", legendFontSize: 12, legendFontFace: "+mn-lt", legendColor: HEX.dk1,
    showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0.000", dataLabelFontSize: 10, dataLabelColor: HEX.dk1, dataLabelFontFace: "+mn-lt",
    catAxisLabelColor: HEX.dk1, valAxisLabelColor: MUTED, catAxisLabelFontSize: 12, valAxisLabelFontSize: 10,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt",
    valGridLine: { color: "E3E8EF", size: 0.5 }, catGridLine: { style: "none" },
    objectName: "Precision recall chart",
  });
  s.addText("* 34 malformed model answers kept as genuine; parser fixed since", {
    x: 0.6, y: 6.62, w: 7.4, h: 0.3, isTextBox: true, fontSize: 10, color: C.accent4, margin: 0,
  });
  const take = [
    ["0.954 / 0.954", "Precision / recall of the default pipeline (precision 95% CI 0.926–0.979), up from 0.495 precision. Both O2 targets met.", C.accent1],
    ["0.908 → 0.954", "Recall gained by showing the model 4 similar labelled examples, at the same precision; zero-shot it missed imports.", C.accent3],
    ["0.819 vs 0.720", "4-class macro-F1 vs rules only (P 0.940 / R 0.983): only the LLM recognises non-security use. NIST passages in the prompt did not help.", C.accent4],
  ];
  take.forEach(([h, b, col], i) => {
    const y = 1.45 + i * 1.75;
    card(s, 8.3, y, 4.4, 1.55, "Takeaway " + i);
    s.addText(h, { x: 8.5, y: y + 0.1, w: 4.0, h: 0.5, isTextBox: true, fontSize: 22, bold: true, color: col, margin: 0 });
    s.addText(b, { x: 8.5, y: y + 0.6, w: 4.0, h: 0.9, isTextBox: true, fontSize: 12, color: C.text1, margin: 0, valign: "top" });
  });
}

// ---------------------------------------------------------------- 10. Benchmark screenshots
{
  const s = content(
    "Benchmark results in the dashboard",
    "The Benchmarks page reads the evaluation outputs directly: headline metrics, every configuration, and the confusion matrix for the default pipeline."
  );
  shot(s, "benchmarks_top.jpg", 0.6, 1.5, 5.95, "Benchmarks page: headline metrics and chart");
  shot(s, "benchmarks_table.jpg", 6.75, 1.5, 5.95, "Benchmarks page: table and confusion matrix");
  s.addText("Headline metrics vs the published baseline, and precision / recall for every configuration", {
    x: 0.6, y: 4.95, w: 5.95, h: 0.6, isTextBox: true, fontSize: 13, color: C.text2, margin: 0, valign: "top",
  });
  s.addText("All configurations, and the default's confusion matrix: 227/238 genuine kept, 150/150 test-code and 79/88 non-real uses filtered", {
    x: 6.75, y: 4.95, w: 5.95, h: 0.6, isTextBox: true, fontSize: 13, color: C.text2, margin: 0, valign: "top",
  });
  card(s, 0.6, 5.8, 12.1, 0.85, "Phase 1 detection strip");
  s.addText([
    { text: "Phase 1 detection:  ", options: { bold: true, color: C.text1 } },
    { text: "21 classes · 115/115 fixture labels · shorbreak recall 1.000, precision 1.000 · flags only 0.9% of the baseline's comment/docstring false positives", options: { color: C.text2 } },
  ], { x: 0.8, y: 5.8, w: 11.7, h: 0.85, isTextBox: true, fontSize: 14, margin: 0, valign: "middle" });
}

// ---------------------------------------------------------------- 11. Website screenshots
section("Demo");
{
  const s = content(
    "The QuantaScan dashboard",
    "Streamlit app, dark theme. Scan page runs the live pipeline with progress per stage; findings table with triage order; each finding shows verdict and reasoning, exposure, replacement with NIST citations, and the code."
  );
  const h1 = shot(s, "scan_overview.jpg", 0.6, 1.45, 7.4, "Scan overview screenshot");
  s.addText("Scan overview: findings by class, severity and source", {
    x: 0.6, y: 1.45 + h1 + 0.1, w: 7.4, h: 0.3, isTextBox: true, fontSize: 12, color: C.text2, margin: 0,
  });
  const rw = 4.4, rx = 12.7 - rw;
  const h2 = shot(s, "finding_detail.jpg", rx, 1.45, rw, "Finding detail screenshot");
  s.addText("Finding detail: verdict, exposure, PQC replacement, code", {
    x: rx, y: 1.45 + h2 + 0.06, w: rw, h: 0.3, isTextBox: true, fontSize: 12, color: C.text2, margin: 0,
  });
  const y3 = 1.45 + h2 + 0.5;
  const h3 = shot(s, "scan_verdicts.jpg", rx, y3, rw, "Classifier verdicts and exposure screenshot");
  s.addText("Classifier verdicts and CodeQL exposure", {
    x: rx, y: y3 + h3 + 0.06, w: rw, h: 0.3, isTextBox: true, fontSize: 12, color: C.text2, margin: 0,
  });
  s.addText([
    { text: "Live: ", options: { bold: true, color: C.text1 } },
    { text: "uv run quantascan dashboard → localhost:8501 · Scan · Benchmarks · How it works", options: { color: C.text2 } },
  ], { x: 0.6, y: 6.1, w: 7.4, h: 0.4, isTextBox: true, fontSize: 13, margin: 0 });
}

// ---------------------------------------------------------------- 12. Future work
section("Next steps");
{
  const s = pres.addSlide({ masterName: "TITLE_DARK", sectionTitle: sectionName });
  s.addText("Future work: Phase 3", {
    x: 0.7, y: 0.55, w: 12, h: 0.8, isTextBox: true, fontSize: 36, bold: true, color: C.background1, margin: 0,
  });
  const fw = [
    ["Mosca risk score (O3)", "x + y > z with data shelf-life, migration effort and call-graph exposure; validate rankings on ≥5 open-source fintech repos with Spearman ρ."],
    ["CBOM and migration report (O4)", "CycloneDX 1.6 cryptographic bill of materials and a per-repository migration plan."],
    ["Harden the classifier", "More non-security examples in the few-shot pool, re-audit inconsistent benchmark labels, and test on real fintech code."],
    ["CI/CD integration", "GitHub Action and Docker image that block new high-risk crypto in pull requests."],
    ["Wider coverage", "JavaScript/TypeScript and C/C++; verify suggested replacements with liboqs."],
  ];
  fw.forEach(([h, b], i) => {
    const y = 1.65 + i * 0.98;
    numDot(s, 0.7, y + 0.05, i + 1, C.accent1, "Future " + (i + 1));
    s.addText(h, { x: 1.3, y, w: 4.2, h: 0.85, isTextBox: true, fontSize: 17, bold: true, color: C.background1, margin: 0, valign: "top" });
    s.addText(b, { x: 5.5, y, w: 7.2, h: 0.85, isTextBox: true, fontSize: 14, color: "CFD8E6", margin: 0, valign: "top" });
  });
  s.addText("Thank you  ·  Questions?", {
    x: 0.7, y: 6.7, w: 12, h: 0.5, isTextBox: true, fontSize: 20, bold: true, color: C.accent1, margin: 0,
  });
  s.addNotes("Phase 3 delivers O3 and O4; the classifier work continues on real fintech repositories.");
}

(async () => {
  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
})();
