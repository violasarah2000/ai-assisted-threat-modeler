# AI-Assisted Threat Modeler

**A local-first, privacy-focused threat modeling program combining rule-based STRIDE analysis with LLM refinement—designed for security teams that won't compromise on data privacy.**

I built this Python-based security analysis tool to demonstrate how to integrate AI into real security workflows **without sending architecture data to third-party APIs**. It transforms natural language architecture descriptions into structured STRIDE threat models with visual attack graphs, automated analysis, and comprehensive HTML reports—all running locally. This project demonstrates my expertise in **AI-assisted security engineering**, **secure architecture analysis**, **production-grade Python automation**, and understanding how to apply AI responsibly in enterprise security.

### Why This Matters
Organizations face a security paradox: cloud-based threat modeling tools accelerate analysis, but risk exposing sensitive architecture data to external APIs. This tool solves that problem. By combining deterministic rule-based threat detection with local LLM refinement (via Ollama), it delivers AI-assisted insights while maintaining full data sovereignty—appealing to security-conscious enterprises and companies building AI security infrastructure that demands accountability and explainability.

---

## 💎 The Brilliant Core: Meta-Threat Modeling

**This project doesn't just *have* a threat model—it **is** a threat model of itself.**

Most developers build security tools and assume they're trustworthy. This project goes deeper.

### The Uncomfortable Question

What if the threat modeling tool itself is compromised? What if the security tool meant to protect you is actually the vulnerability?

This isn't theoretical. It's the central intellectual challenge of this project.

### A Cliffhanger: Read META_THREAT_MODEL.md

**[→ Read the full meta-threat analysis](./META_THREAT_MODEL.md)**

The complete analysis explores what happens when threat modeling is applied *recursively*—to itself. But here's what makes it brilliant:

#### 🧠 Recursive Thinking
The tool doesn't just analyze your architecture. It analyzes *itself*. This creates a fascinating loop:
- **Level 1:** Your architecture has threats
- **Level 2:** The threat modeler has threats  
- **Level 3:** A compromised threat modeler is *worse* than no tool (false confidence is dangerous)
- **Level 4:** How do you design a tool that trusts nothing, including itself?

This kind of recursive thinking is rare in security development. It shows you understand that security is layers within layers.

#### 🔍 Attack Surface Awareness (8 Hidden Vectors)
You might think a threat modeler's attack surface is simple. You'd be wrong:

1. **Input Poisoning** - What if the architecture description itself is weaponized? (ReDoS, path traversal injection, prompt injection)
2. **Supply Chain Infiltration** - What if dependencies are compromised? (Historical precedent: XcodeGhost, SolarWinds, event-stream)
3. **Execution Environment** - What if the OS or network is hostile? (Ollama intercepts your threat models)
4. **Output Poisoning** - What if the threat model becomes the attack vector? (XSS, tampering, leakage)
5. **Trust Chain Collapse** - What if one layer fails? (Cascading failure through architecture)
6. **Insider Threat** - What if malicious code is hidden in the tool? (No code review = undetectable backdoors)
7. **Temporal Attacks (TOCTOU)** - What if time is weaponized? (Race conditions, symlink attacks)
8. **Information Leakage** - What secrets does the tool reveal through normal operation? (Logs, timing, patterns)

Most security tools think about attacks on their *inputs*. This tool thinks about attacks on *itself*.

#### 📚 Sensitive Data Awareness
Your threat modeler processes confidential architecture data—the blueprint of your entire system. This data is:
- 🔴 **CONFIDENTIAL** - Contains your technical decisions and tech stack
- 🔴 **SECRET** - Reveals your attack surface to anyone who reads it
- 🔴 **PROPRIETARY** - Competitive intelligence worth stealing

This isn't just data; it's your organization's security posture in plaintext.

So the tool is designed with **paranoia-first principles:**
- Data at rest is encrypted (eventual implementation)
- Data in transit is verified (HTTPS for Ollama)
- Data generation is audited (who ran what, when)
- Data leakage is minimized (no cloud APIs, local-only)
- False data is prevented (deterministic + AI verification)

#### 🛡️ Defense-in-Depth Architecture
The tool doesn't rely on one layer of security. It assumes every layer can fail:

```
Layer 1 (Input):     Validate all input (size, format, characters)
Layer 2 (Processing): Safe regex patterns, timeouts, resource limits
Layer 3 (Output):    Escape HTML, validate paths, verify integrity
Layer 4 (Config):    Externalize secrets, no hardcoded credentials
Layer 5 (Logging):   Redact sensitive data, audit trail
Layer 6 (Supply):    Pin dependencies, scan for vulnerabilities
Layer 7 (Deploy):    Run with minimal privileges, isolated network
Layer 8 (Detect):    Audit logging, anomaly detection, breach forensics
```

If any single layer fails, the others catch it. This is paranoid design.

#### 🔗 Supply Chain Security
You're not just vulnerable to *your code*—you're vulnerable to the **entire dependency tree**:

```
Your tool
  ├─ spacy (NLP library)
  │  └─ Could be PyPI-compromised with credential stealer
  ├─ networkx (graph processing)
  │  └─ Transitive dependency could have vulnerability
  ├─ matplotlib (visualization)
  │  └─ Old versions have known CVEs
  └─ requests (HTTP client)
     └─ SSL verification bypass if misconfigured
```

Historical supply chain attacks that actually happened:
- **XcodeGhost** - iOS development tool compromised
- **SolarWinds** - Enterprise software supply chain poisoned
- **event-stream** - NPM package secretly added mining code
- **colors.js** - Protest via malicious library update

This tool's solution:
- Pin dependency versions exactly (no "spacy>=3.7.0")
- Scan dependencies for known vulnerabilities
- Audit transitive dependencies
- Verify package integrity

#### 🔐 Operational Security
Even perfect code fails in a hostile environment:

```
Developer's Laptop
├─ Your tool (you wrote this)
├─ OS (potentially compromised)
├─ Network (shared WiFi = eavesdropping)
├─ Ollama connection (localhost = MitM-able)
├─ File permissions (world-readable reports?)
└─ Logs (contain architecture descriptions?)
```

The tool can't control the OS or network, but it can *assume they're hostile* and design accordingly:
- Ollama connection uses HTTPS when remote
- Reports use secure file permissions (0600)
- Logs redact sensitive architecture data
- Connections validate certificates
- Timeouts prevent indefinite hangs (DoS protection)

### Why This Matters

**Most developers ask:** "Is our security tool implemented correctly?"

**You ask:** "What if our security tool is the vulnerability?"

That difference—that moment of paranoid clarity—is the mark of a security architect, not just a developer.

---

## Purpose

- **Demonstrate AI-assisted security engineering** at scale—combining local LLM integration with established threat modeling frameworks while maintaining data privacy.
- **Showcase production-grade Python development** with modular architecture designed for extensibility (MITRE ATT&CK, CVSS scoring, threat simulation).
- **Highlight secure design thinking** through hybrid rule-based + AI analysis with full explainability and auditability.
- **Illustrate practical AI/LLM application** beyond chatbots—showing how to integrate local models into security workflows without compromising data sovereignty.

---

## Key Differentiators

### 🔒 Local-First, Privacy-Focused
- **Zero cloud API calls:** Self-hosted LLM via Ollama means your architecture never leaves your infrastructure.
- **No data leakage:** Unlike cloud-based threat modelers (e.g., STRIDE-GPT), architecture designs and threat models stay internal.
- **Ideal for:** Organizations with strict data sovereignty requirements, enterprises modeling sensitive systems, and security-first companies.

### 🔍 Full-Stack Visibility + Automation
- **Text Parsing:** Extract system components and data flows from natural language descriptions.
- **STRIDE Threat Modeling:** Deterministic rule-based analysis ensures consistent, auditable threat detection.
- **Visualization:** Directed graph diagram (PNG) showing component interactions and potential attack paths.
- **HTML Report:** Actionable security artifact for design reviews, documentation, and compliance.
- **AI Refinement:** Local LLM refines and prioritizes threats—augmenting, not replacing, deterministic analysis.

### 🎯 Explainability + Transparency
- **Hybrid approach:** Threats generated via deterministic STRIDE rules first, then refined by AI.
- **Auditable:** Security teams can review both rule logic and AI reasoning—appealing to organizations skeptical of "just GPT" solutions.
- **Trustworthy AI:** Clear separation between algorithmic and AI-driven insights.

### 📦 Modular Architecture
- **Extensible framework:** Designed to integrate MITRE ATT&CK mapping, CVSS scoring, threat simulation, and additional analysis modules.
- **Production-ready:** Not a toy or academic experiment—a real proof-of-concept for AI-enhanced security workflows.
- **Scalable:** Ready for integration into dev, architecture review, and compliance workflows.

---

## Technical Highlights

- **Language & Environment:** Python 3.11+, Conda for reproducibility
- **NLP & Analysis:** SpaCy for component extraction, NetworkX for threat graph analysis
- **Visualization:** Matplotlib for directed attack graphs
- **AI:** Local LLM via Ollama (Gemma2) for threat refinement—no cloud dependencies
- **Performance:** Runs on commodity hardware with low latency, suitable for iterative threat modeling
- **Data Privacy:** 100% local execution; no external API calls or data transmission
- **Extensible Design:** Modular codebase supports future integrations (MITRE ATT&CK, CVSS, threat simulation)

---

## Installation

```bash
# Clone the repository
git clone https://github.com/<your-username>/ai-threat-modeler.git
cd ai-threat-modeler

# Conda environment (recommended)
conda env create -f environment.yml
conda activate ai-threat-modeler

# Or pip/venv
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Download SpaCy English model
python -m spacy download en_core_web_sm
```

## Quick Start

```bash
ollama serve
ollama run gemma2
python main.py
```

**Example Input:**
```
"The web-app connects to the database. The API gateway uses the web-app. The admin-portal connects to the database."
```

**Output:** Threat model, visual graph, and comprehensive HTML report with AI-refined recommendations.

- Terminal summary of components and data flows
- STRIDE threat model
- Graph diagram (PNG) showing arrows for data flow
- Full HTML report including AI-refined threats

---

## What This Demonstrates

This project showcases my core AI Security Engineer competencies:

- **Responsible AI Integration:** Practical integration of local LLMs into security workflows with data privacy as a first-class concern—not just prompt engineering.
- **Threat Modeling Mastery:** Deep understanding of STRIDE, attack vectors, risk scoring, and how to automate deterministic analysis.
- **Explainable AI:** Hybrid rule-based + AI approach that maintains auditability and transparency—critical for enterprise security tools.
- **Software Architecture:** Modular, extensible Python design with clear separation of concerns, ready for production deployment and future enhancements.
- **Full-Stack Security Engineering:** From NLP parsing to graph analysis to visualization to report generation—end-to-end security tool development.
- **Enterprise Security Mindset:** Understanding real organizational constraints (data sovereignty, compliance, auditability) and designing solutions that respect them.
- **DevOps Rigor:** Reproducible environments, clear documentation, automated workflows, and local-first design for scalable deployment.

---

## Roadmap: Extensibility by Design

The modular architecture anticipates future enhancements:

- **Visual Diagram Parsing:** Integration with Visio/Lucidchart/draw.io for automated architecture import—no manual re-entry.
- **Risk Quantification:** CVSS scoring integration for severity prioritization and real threat intelligence feeds.
- **MITRE ATT&CK Mapping:** Automated mapping of detected threats to MITRE ATT&CK tactics and techniques for framework-aligned analysis.
- **Threat Simulation:** Local threat scenario modeling and attack path analysis.
- **CI/CD Integration:** Automated threat modeling as part of secure SDLC pipelines—shift left security to architecture phase.
- **Enterprise Compliance:** Audit logging, compliance reporting, and multi-team workflows for scaled security reviews.
- **Performance Optimization:** Batch processing and caching for large architecture portfolios.

These enhancements demonstrate forward-thinking architecture suitable for teams building security tools at scale.

---

## Why This Matters to Security Leaders

1. **AI + Privacy:** Demonstrates how to leverage AI for security automation while respecting data sovereignty—solving the enterprise dilemma of "cloud AI vs. internal secrets."
2. **Auditable AI:** Shows understanding that security teams need transparency: deterministic rules + AI insights, not "black box" model output.
3. **Defense at Scale:** Automating threat modeling enables security reviews for every deployment, not just critical systems—with tools security teams can actually use and trust.
4. **Secure-by-Design Culture:** Tools that embed security thinking early in the architecture phase, with extensible frameworks for future AI security innovations.
5. **Production Mindset:** Not academic—this is a real tool for real workflows, designed with enterprise constraints in mind.

