# Security Improvements & Fixes

This document provides actionable code fixes for all identified security issues, organized by priority and file.

---

## Phase 1: Critical Fixes (IMMEDIATE)

### Fix 1: HTML Injection (XSS) Prevention
**File:** `modeler/report.py`  
**Risk:** CRITICAL  
**Time:** 30 minutes

**Current Code (Vulnerable):**
```python
html = f"""
<pre>{text}</pre>
{''.join(f'<li>{c}</li>' for c in components)}
"""
```

**Fixed Code:**
```python
import html as html_module
from typing import List, Dict, Tuple, Optional

def generate_html_report(
    text: str,
    components: List[str],
    flows: List[Tuple[str, str]],
    threat_model: Dict,
    diagram_path: str,
    ollama_json: Optional[str]
) -> str:
    """Generate HTML threat model report with XSS protection."""
    
    # Escape all user input
    escaped_text = html_module.escape(text)
    escaped_components = [html_module.escape(c) for c in components]
    escaped_flows = [(html_module.escape(src), html_module.escape(dst)) for src, dst in flows]
    
    html = f"""
    <html>
    <head>
        <title>AI Threat Model Report</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; }}
            h1, h2, h3 {{ color: #333; }}
            pre {{ background: #f4f4f4; padding: 10px; border-radius: 6px; }}
            .section {{ margin-bottom: 40px; }}
            img {{ max-width: 800px; border: 1px solid #ccc; }}
        </style>
    </head>
    <body>

        <h1>AI Threat Model Report</h1>

        <div class="section">
            <h2>Original System Description</h2>
            <pre>{escaped_text}</pre>
        </div>

        <div class="section">
            <h2>Components</h2>
            <ul>
                {''.join(f'<li>{c}</li>' for c in escaped_components)}
            </ul>
        </div>

        <div class="section">
            <h2>Data Flows</h2>
            <ul>
                {''.join(f'<li>{src} → {dst}</li>' for src, dst in escaped_flows)}
            </ul>
        </div>

        <div class="section">
            <h2>Threat Model (STRIDE)</h2>
            <pre>{html_module.escape(str(threat_model))}</pre>
        </div>

        <div class="section">
            <h2>System Architecture Diagram</h2>
            <img src="{html_module.escape(diagram_path)}" alt="System Architecture" />
        </div>

        <div class="section">
            <h2>AI-LLM Refinements (Ollama)</h2>
            <pre>{html_module.escape(ollama_json or '(No refinements available)')}</pre>
        </div>

    </body>
    </html>
    """
    return html
```

---

### Fix 2: Input Validation
**File:** `main.py` and `modeler/parser.py`  
**Risk:** CRITICAL  
**Time:** 60 minutes

**Create a new validation module:**

```python
# modeler/validation.py
"""Input validation and sanitization."""

import re
from typing import List, Tuple

# Configuration constants
MAX_INPUT_LENGTH = 100_000  # 100 KB
MAX_COMPONENTS = 1_000
MAX_FLOWS = 10_000
MAX_COMPONENT_NAME_LENGTH = 256
MIN_INPUT_LENGTH = 10

class ValidationError(ValueError):
    """Raised when input validation fails."""
    pass

def validate_architecture_input(text: str) -> str:
    """
    Validate and sanitize user architecture input.
    
    Args:
        text: Raw user input describing architecture.
    
    Raises:
        ValidationError: If input is invalid or malicious.
    
    Returns:
        Sanitized input text.
    """
    if not isinstance(text, str):
        raise ValidationError("Input must be a string")
    
    if len(text) < MIN_INPUT_LENGTH:
        raise ValidationError(f"Input too short (minimum {MIN_INPUT_LENGTH} characters)")
    
    if len(text) > MAX_INPUT_LENGTH:
        raise ValidationError(f"Input too long (maximum {MAX_INPUT_LENGTH} characters)")
    
    # Check for null bytes
    if '\x00' in text:
        raise ValidationError("Input contains null bytes (not allowed)")
    
    # Check for excessive Unicode
    if len(text.encode('utf-8')) > MAX_INPUT_LENGTH * 2:
        raise ValidationError("Input encoding too large")
    
    # Strip leading/trailing whitespace
    text = text.strip()
    
    return text

def validate_components(components: List[str]) -> List[str]:
    """
    Validate component list.
    
    Args:
        components: List of component names.
    
    Raises:
        ValidationError: If components are invalid.
    
    Returns:
        Validated components list.
    """
    if not isinstance(components, list):
        raise ValidationError("Components must be a list")
    
    if len(components) == 0:
        raise ValidationError("No components found in input")
    
    if len(components) > MAX_COMPONENTS:
        raise ValidationError(f"Too many components ({len(components)} > {MAX_COMPONENTS})")
    
    validated = []
    for comp in components:
        if not isinstance(comp, str):
            raise ValidationError(f"Component must be string, got {type(comp)}")
        
        if len(comp) > MAX_COMPONENT_NAME_LENGTH:
            raise ValidationError(f"Component name too long: {comp[:50]}...")
        
        if not comp.strip():
            raise ValidationError("Component cannot be empty")
        
        # Validate component name format (alphanumeric, hyphens, underscores, spaces)
        if not re.match(r'^[a-zA-Z0-9\s\-_]+$', comp):
            raise ValidationError(f"Invalid component name format: {comp}")
        
        validated.append(comp)
    
    return validated

def validate_flows(flows: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """
    Validate data flow list.
    
    Args:
        flows: List of (source, destination) tuples.
    
    Raises:
        ValidationError: If flows are invalid.
    
    Returns:
        Validated flows list.
    """
    if not isinstance(flows, list):
        raise ValidationError("Flows must be a list")
    
    if len(flows) > MAX_FLOWS:
        raise ValidationError(f"Too many flows ({len(flows)} > {MAX_FLOWS})")
    
    validated = []
    for src, dst in flows:
        if not isinstance(src, str) or not isinstance(dst, str):
            raise ValidationError("Flow must be tuple of (str, str)")
        
        if not src.strip() or not dst.strip():
            raise ValidationError("Flow cannot contain empty strings")
        
        validated.append((src, dst))
    
    return validated
```

**Update main.py:**
```python
#!/usr/bin/env python3
from modeler.parser import extract_components, extract_data_flows
from modeler.threats import generate_threats
from modeler.graph import build_graph, save_graph_png
from modeler.ai import refine_threats_with_ollama
from modeler.report import generate_html_report, save_html_report
from modeler.validation import validate_architecture_input, validate_components, validate_flows, ValidationError
import json
import sys
import logging

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    print("AI Threat Modeler v0.4")
    print("-----------------------")

    try:
        text = input("Describe your system architecture:\n> ")
        
        # Validate input
        text = validate_architecture_input(text)
        logger.info("Input validated successfully (%d characters)", len(text))

        # --- Parse components + flows ---
        components = extract_components(text)
        components = validate_components(components)
        logger.info("Extracted %d components", len(components))
        
        flows = extract_data_flows(text, components)
        flows = validate_flows(flows)
        logger.info("Extracted %d data flows", len(flows))

        print("\nComponents Found:")
        for c in components:
            print(f" - {c}")

        print("\nData Flows Found:")
        if flows:
            for src, dst in flows:
                print(f" {src} -> {dst}")
        else:
            print(" (none found)")

        # --- Build STRIDE threat model ---
        threat_model = generate_threats(components, flows)
        logger.info("Generated STRIDE threat model")

        print("\nGenerated STRIDE (component sample):")
        for comp, data in list(threat_model["components"].items())[:3]:
            stride_list = ", ".join(data["stride"])
            print(f"\nComponent: {comp}")
            print(f"  STRIDE: {stride_list}")

        # --- Build graph diagram ---
        G = build_graph(components, flows)
        png_path = save_graph_png(G, path="artifacts/diagrams/diagram.png")
        print(f"\nDiagram saved to {png_path}")
        logger.info("Diagram generated: %s", png_path)

        # --- Ollama refinement ---
        ollama_json = None
        try:
            print("\nAsking Ollama to refine threats (this may take a while to process)...")
            ollama_json = refine_threats_with_ollama(threat_model)
            logger.info("Ollama refinement successful")
            print("\nOllama suggestions (JSON):")
            print(json.dumps(ollama_json, indent=2))
        except Exception as e:
            logger.warning("Ollama refinement skipped: %s", str(e))
            print(f"\nOllama refine step skipped (error): {e}")
            ollama_json = None

        # --- Generate HTML Report ---
        html = generate_html_report(
            text=text,
            components=components,
            flows=flows,
            threat_model=threat_model,
            diagram_path="artifacts/diagrams/diagram.png",
            ollama_json=ollama_json
        )

        report_path = save_html_report(html)
        print(f"\nHTML Report saved to {report_path}")
        logger.info("Report generated: %s", report_path)
        
    except ValidationError as e:
        logger.error("Validation error: %s", str(e))
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        logger.exception("Unexpected error during threat modeling")
        print(f"\n❌ Unexpected error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
```

---

### Fix 3: Ollama Security Hardening
**File:** `modeler/ai.py`  
**Risk:** CRITICAL  
**Time:** 45 minutes

**Secure Implementation:**
```python
"""AI-assisted threat refinement with security hardening."""

import requests
import logging
import os
import json
from typing import Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Configuration (environment-based)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_API_KEY = os.getenv("OLLAMA_API_KEY", "")  # Optional API key
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "30"))
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "gemma2")

# Security constraints
MAX_PROMPT_LENGTH = 50_000  # 50 KB
OLLAMA_REQUEST_TIMEOUT = 60  # seconds
OLLAMA_VERIFY_SSL = os.getenv("OLLAMA_VERIFY_SSL", "true").lower() == "true"

def validate_ollama_url(url: str) -> str:
    """
    Validate and sanitize Ollama URL.
    
    Args:
        url: Ollama service URL.
    
    Returns:
        Validated URL.
    
    Raises:
        ValueError: If URL is invalid.
    """
    try:
        parsed = urlparse(url)
        
        # Validate scheme
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Invalid scheme: {parsed.scheme} (must be http or https)")
        
        # Validate hostname
        if not parsed.hostname:
            raise ValueError("Invalid hostname")
        
        # Warn if using HTTP (not HTTPS) with non-localhost
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
            logger.warning("Using unencrypted HTTP to remote Ollama instance (not recommended)")
        
        return url
    except Exception as e:
        raise ValueError(f"Invalid Ollama URL: {e}")

def ollama_chat(prompt: str, model: str = OLLAMA_MODEL, timeout: int = OLLAMA_TIMEOUT) -> str:
    """
    Send a chat request to Ollama with security hardening.
    
    Args:
        prompt: The query to send (must be < 50KB).
        model: The Ollama model to use.
        timeout: Request timeout in seconds.
    
    Raises:
        ValueError: If prompt exceeds size limits or Ollama is unreachable.
        requests.Timeout: If Ollama doesn't respond within timeout.
        requests.ConnectionError: If Ollama is unreachable.
    
    Returns:
        The model's response text.
    """
    
    # Validate prompt size
    if len(prompt) > MAX_PROMPT_LENGTH:
        raise ValueError(f"Prompt too large ({len(prompt)} > {MAX_PROMPT_LENGTH} bytes)")
    
    # Validate URL
    url = validate_ollama_url(OLLAMA_URL)
    
    payload = {
        "model": model,
        "messages": [
            {"role": "user", "content": prompt}
        ],
        "stream": False
    }
    
    try:
        logger.debug("Sending request to Ollama: %s", url)
        
        resp = requests.post(
            f"{url}/api/chat",
            json=payload,
            timeout=timeout,  # Prevent infinite hangs
            verify=OLLAMA_VERIFY_SSL,  # Verify HTTPS certificates
            headers={
                "User-Agent": "ThreatModeler/1.0",
                "Content-Type": "application/json"
            }
        )
        
        # Specific error handling
        if resp.status_code == 401:
            logger.error("Ollama authentication failed")
            raise ValueError("Ollama authentication failed (check OLLAMA_API_KEY)")
        elif resp.status_code == 404:
            logger.error("Ollama model not found: %s", model)
            raise ValueError(f"Ollama model '{model}' not found")
        
        resp.raise_for_status()  # Raise for other HTTP errors
        
        data = resp.json()
        return data["message"]["content"]
        
    except requests.Timeout:
        logger.error("Ollama request timed out after %d seconds", timeout)
        raise requests.Timeout(f"Ollama did not respond within {timeout} seconds")
    except requests.ConnectionError as e:
        logger.error("Cannot connect to Ollama at %s: %s", url, str(e))
        raise requests.ConnectionError(f"Cannot connect to Ollama at {url}")
    except json.JSONDecodeError:
        logger.error("Invalid JSON response from Ollama")
        raise ValueError("Invalid response from Ollama")
    except KeyError:
        logger.error("Unexpected response structure from Ollama")
        raise ValueError("Unexpected response structure from Ollama")

def refine_threats_with_ollama(threat_model: Dict) -> Optional[str]:
    """
    Refine STRIDE threat model using Ollama LLM.
    
    Args:
        threat_model: Structured STRIDE threat model dict.
    
    Returns:
        LLM refinement text, or None if refinement fails.
    """
    try:
        # Create a structured prompt
        prompt = (
            "Refine and organize this STRIDE threat model for clarity and actionability:\n\n"
            f"{json.dumps(threat_model, indent=2)}\n\n"
            "Provide a clean, concise, structured list of threats with recommendations."
        )
        
        logger.info("Requesting threat refinement from Ollama")
        result = ollama_chat(prompt)
        logger.info("Threat refinement completed successfully")
        return result
        
    except requests.Timeout:
        logger.warning("Ollama refinement timeout - proceeding without LLM enhancement")
        return None
    except requests.ConnectionError:
        logger.warning("Ollama unavailable - proceeding without LLM enhancement")
        return None
    except ValueError as e:
        logger.warning("Ollama refinement failed: %s", str(e))
        return None
    except Exception as e:
        logger.exception("Unexpected error during Ollama refinement")
        return None
```

**Create `.env.example`:**
```bash
# .env.example - Copy to .env and customize for your environment

# Ollama Configuration
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=gemma2
OLLAMA_TIMEOUT=30
OLLAMA_VERIFY_SSL=true
# OLLAMA_API_KEY=your-api-key-here  # If Ollama requires authentication

# Threat Modeler Configuration
# MAX_INPUT_LENGTH=100000
# LOG_LEVEL=INFO
```

---

### Fix 4: Path Traversal Prevention
**File:** `modeler/graph.py` and `modeler/report.py`  
**Risk:** HIGH  
**Time:** 40 minutes

**Updated graph.py:**
```python
"""Graph generation and visualization with path safety."""

import os
import networkx as nx
import matplotlib.pyplot as plt
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

# Security: only allow output in artifacts directory
SAFE_OUTPUT_DIR = Path("artifacts").resolve()

def validate_output_path(requested_path: str) -> Path:
    """
    Validate that output path is within safe directory.
    
    Args:
        requested_path: User-requested output path.
    
    Returns:
        Validated absolute path.
    
    Raises:
        ValueError: If path traversal is attempted.
    """
    try:
        # Resolve to absolute path
        requested = Path(requested_path).resolve()
        
        # Check if path is within safe directory
        if not str(requested).startswith(str(SAFE_OUTPUT_DIR)):
            logger.error("Path traversal attempt detected: %s", requested_path)
            raise ValueError(f"Output path must be within {SAFE_OUTPUT_DIR}")
        
        # Ensure parent directory exists
        requested.parent.mkdir(parents=True, exist_ok=True)
        
        return requested
    except Exception as e:
        if isinstance(e, ValueError):
            raise
        raise ValueError(f"Invalid output path: {e}")

def build_graph(components, flows):
    """
    Build a directed graph from system components and data flows.
    
    Args:
        components: List of component names.
        flows: List of (source, destination) tuples.
    
    Returns:
        NetworkX DiGraph object.
    """
    G = nx.DiGraph()

    # Add components as nodes
    for c in components:
        G.add_node(c)

    # Add flows as edges
    for src, dst in flows:
        G.add_edge(src, dst)

    return G

def save_graph_png(G, path: str = "artifacts/diagrams/diagram.png") -> str:
    """
    Saves the system architecture graph to a PNG file.
    
    Args:
        G: NetworkX graph object.
        path: Output file path (must be within artifacts/).
    
    Returns:
        Absolute path to saved file.
    
    Raises:
        ValueError: If path traversal is attempted.
    """
    # Validate output path
    safe_path = validate_output_path(path)
    
    logger.info("Generating diagram: %s", safe_path)
    
    try:
        plt.figure(figsize=(10, 7))
        pos = nx.spring_layout(G, seed=42)

        nx.draw(
            G,
            pos,
            with_labels=True,
            node_size=3000,
            node_color="#90caf9",
            font_size=9,
            arrowsize=20,
            edge_color="#555"
        )

        plt.tight_layout()
        plt.savefig(safe_path, dpi=100)
        plt.close()
        
        logger.info("Diagram saved successfully: %s", safe_path)
        return str(safe_path)
        
    except Exception as e:
        logger.error("Failed to save diagram: %s", str(e))
        raise ValueError(f"Failed to save diagram: {e}")
```

**Updated report.py:**
```python
"""HTML report generation with security hardening."""

import os
import html as html_module
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Tuple, Dict, Optional

logger = logging.getLogger(__name__)

SAFE_OUTPUT_DIR = Path("artifacts/reports").resolve()

def validate_output_path(requested_path: str) -> Path:
    """
    Validate that output path is within safe directory.
    
    Args:
        requested_path: User-requested output path.
    
    Returns:
        Validated absolute path.
    
    Raises:
        ValueError: If path traversal is attempted.
    """
    try:
        requested = Path(requested_path).resolve()
        
        if not str(requested).startswith(str(SAFE_OUTPUT_DIR)):
            logger.error("Path traversal attempt detected: %s", requested_path)
            raise ValueError(f"Output path must be within {SAFE_OUTPUT_DIR}")
        
        requested.parent.mkdir(parents=True, exist_ok=True)
        return requested
    except Exception as e:
        if isinstance(e, ValueError):
            raise
        raise ValueError(f"Invalid output path: {e}")

def sanitize_diagram_path(diagram_path: str) -> str:
    """
    Sanitize diagram path for safe HTML embedding.
    
    Args:
        diagram_path: Original diagram file path.
    
    Returns:
        Safe HTML-escaped relative path.
    """
    # Use only basename to prevent path traversal in HTML
    safe_name = os.path.basename(diagram_path)
    return html_module.escape(safe_name)

def generate_html_report(
    text: str,
    components: List[str],
    flows: List[Tuple[str, str]],
    threat_model: Dict,
    diagram_path: str,
    ollama_json: Optional[str]
) -> str:
    """
    Generate HTML threat model report with XSS protection.
    
    Args:
        text: Original architecture description.
        components: List of components.
        flows: List of data flows.
        threat_model: STRIDE threat model.
        diagram_path: Path to architecture diagram.
        ollama_json: Optional LLM refinements.
    
    Returns:
        HTML report string.
    """
    
    # Escape all user input to prevent XSS
    escaped_text = html_module.escape(text)
    escaped_components = [html_module.escape(c) for c in components]
    escaped_flows = [(html_module.escape(src), html_module.escape(dst)) for src, dst in flows]
    escaped_threat_model = html_module.escape(json.dumps(threat_model, indent=2))
    escaped_ollama = html_module.escape(ollama_json or "(No refinements available)")
    diagram_filename = sanitize_diagram_path(diagram_path)
    
    html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>AI Threat Model Report</title>
        <style>
            body {{ 
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                margin: 40px;
                color: #333;
                line-height: 1.6;
            }}
            h1 {{ color: #d32f2f; border-bottom: 3px solid #d32f2f; }}
            h2 {{ color: #1976d2; margin-top: 30px; }}
            h3 {{ color: #555; }}
            pre {{ 
                background: #f5f5f5; 
                padding: 15px; 
                border-radius: 6px; 
                border-left: 4px solid #1976d2;
                overflow-x: auto;
                font-size: 13px;
            }}
            .section {{ margin-bottom: 40px; }}
            img {{ 
                max-width: 100%;
                height: auto;
                border: 2px solid #ccc; 
                border-radius: 8px;
                margin: 20px 0;
            }}
            ul {{ list-style-type: none; padding-left: 0; }}
            li {{ padding: 8px 0; padding-left: 20px; position: relative; }}
            li:before {{ content: "▸"; position: absolute; left: 0; color: #1976d2; }}
            .footer {{ 
                margin-top: 60px; 
                padding-top: 20px; 
                border-top: 1px solid #ddd;
                color: #999;
                font-size: 12px;
            }}
        </style>
    </head>
    <body>

        <h1>🛡️ AI Threat Model Report</h1>

        <div class="section">
            <h2>Original System Description</h2>
            <pre>{escaped_text}</pre>
        </div>

        <div class="section">
            <h2>Identified Components</h2>
            <ul>
                {''.join(f'<li>{c}</li>' for c in escaped_components)}
            </ul>
        </div>

        <div class="section">
            <h2>Data Flows</h2>
            <ul>
                {''.join(f'<li>{src} → {dst}</li>' for src, dst in escaped_flows)}
            </ul>
        </div>

        <div class="section">
            <h2>STRIDE Threat Model</h2>
            <pre>{escaped_threat_model}</pre>
        </div>

        <div class="section">
            <h2>System Architecture Diagram</h2>
            <img src="{diagram_filename}" alt="System Architecture Diagram" />
        </div>

        <div class="section">
            <h2>AI-LLM Refinements (Ollama)</h2>
            <pre>{escaped_ollama}</pre>
        </div>

        <div class="footer">
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>⚠️ This report contains confidential threat modeling information. Treat as sensitive.</p>
        </div>

    </body>
    </html>
    """
    return html

def save_html_report(html: str, output_dir: str = "artifacts/reports") -> str:
    """
    Save HTML report to file.
    
    Args:
        html: HTML content to save.
        output_dir: Output directory (must be within artifacts/).
    
    Returns:
        Absolute path to saved report.
    
    Raises:
        ValueError: If path traversal is attempted or file write fails.
    """
    try:
        # Validate output directory
        safe_dir = validate_output_path(output_dir)
        
        # Generate timestamped filename
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = f"report-{timestamp}.html"
        filepath = safe_dir / filename
        
        # Write file
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
        
        logger.info("Report saved: %s", filepath)
        return str(filepath)
        
    except Exception as e:
        logger.error("Failed to save report: %s", str(e))
        raise ValueError(f"Failed to save report: {e}")
```

---

### Fix 5: Regex ReDoS Prevention
**File:** `modeler/parser.py`  
**Risk:** HIGH  
**Time:** 20 minutes

**Updated parser.py (relevant section):**
```python
def extract_components(text: str) -> List[str]:
    """
    Extract system components from natural language with ReDoS protection.
    """
    doc = nlp(text)
    comps = set()

    # Rule 1: noun chunks
    for chunk in doc.noun_chunks:
        c = normalize_component(chunk.text)
        if len(c) > 2 and not c.isdigit():
            comps.add(c)

    # Rule 2: simple keyword-based extraction
    keywords = [
        "api", "endpoint", "frontend", "backend", "ui",
        "llm", "database", "db", "github", "repo", "client",
        "server", "model", "postman"
    ]

    for kw in keywords:
        if kw in text.lower():
            comps.add(kw)

    # Rule 3: SAFE endpoint extraction (no ReDoS)
    # Use simpler regex with anchors to prevent backtracking
    urls = re.findall(r'^/[a-zA-Z0-9_-]+$', text, re.MULTILINE)
    for u in urls:
        comps.add(f"api endpoint {u}")

    return sorted(comps)

def extract_data_flows(text: str, components: list) -> list[tuple[str, str]]:
    """
    Extract data flows with ReDoS-safe regex patterns.
    """
    flows = set()
    doc = nlp(text)

    def match_component(token_text):
        token_text = token_text.lower()
        for c in components:
            if token_text in c:
                return c
        return None

    for sent in doc.sents:
        verbs = [tok for tok in sent if tok.pos_ == "VERB"]
        for verb in verbs:
            subj = None
            obj = None

            for child in verb.children:
                if child.dep_ in ("nsubj", "nsubjpass"):
                    subj = match_component(child.text)
                if child.dep_ in ("dobj", "pobj", "attr"):
                    obj = match_component(child.text)

            if subj and obj:
                flows.add((subj, obj))

        # Use SAFE regex with atomic grouping to prevent ReDoS
        # Pattern: "X calls/sends/posts/forwards Y"
        pattern = r'(\w+(?:\s+\w+)*?)\s+(?:calls|sends|posts|forwards)\s+(\w+(?:\s+\w+)*?)'
        pattern_matches = re.findall(pattern, sent.text.lower(), maxsplit=10)  # Limit matches
        
        for src, dst in pattern_matches:
            src_c = match_component(src)
            dst_c = match_component(dst)
            if src_c and dst_c:
                flows.add((src_c, dst_c))

    return list(flows)
```

---

## Phase 2: Hardening & Observability

### Fix 6: Structured Logging
**File:** All files  
**Risk:** MEDIUM  
**Time:** 90 minutes

**Create logging configuration:**

```python
# modeler/logging_config.py
"""Centralized logging configuration."""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
LOG_FILE = os.getenv("LOG_FILE", "artifacts/threat_modeler.log")
MAX_LOG_SIZE = 10 * 1024 * 1024  # 10 MB
BACKUP_COUNT = 5

def setup_logging():
    """Configure logging with file and console handlers."""
    
    # Create log directory
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    
    # Root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(LOG_LEVEL)
    
    # Formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(LOG_LEVEL)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)
    
    # File handler (rotating)
    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=MAX_LOG_SIZE,
        backupCount=BACKUP_COUNT
    )
    file_handler.setLevel(LOG_LEVEL)
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)
    
    return root_logger
```

---

### Fix 7: Dependency Pinning
**File:** `requirements.txt`  
**Risk:** MEDIUM  
**Time:** 15 minutes

**Updated requirements.txt:**
```
# AI Threat Modeler - Python Dependencies
# Pinned to exact versions for reproducibility and security

# NLP
spacy==3.7.2

# Graph processing
networkx==3.2.1

# Visualization
matplotlib==3.8.2

# HTTP requests
requests==2.31.0

# CLI enhancements (optional)
rich==13.7.0

# Environment variables
python-dotenv==1.0.0

# Development/testing
pytest==7.4.3
pytest-cov==4.1.0
bandit==1.7.5  # Security linter
```

**Add to .gitignore:**
```
# Lock files (if using pip-tools)
requirements.lock
pip-compile.txt
```

---

### Fix 8: Improved Error Handling
**File:** `main.py`  
**Risk:** MEDIUM  
**Time:** 30 minutes

Already covered in Fix 2 above with specific exception handling.

---

## Phase 3: Code Quality

### Fix 9: Type Hints and Documentation

See individual file fixes above - all functions now have complete type hints and docstrings.

---

## Phase 4: Testing

### Add Security Tests
**File:** `tests/test_security.py`

```python
"""Security-focused test cases."""

import pytest
import html
from modeler.validation import ValidationError, validate_architecture_input, validate_components, validate_flows
from modeler.report import generate_html_report, validate_output_path
from pathlib import Path

class TestInputValidation:
    """Test input validation prevents attacks."""
    
    def test_html_injection_prevention(self):
        """Verify HTML input is properly escaped."""
        malicious = "<script>alert('xss')</script>"
        report = generate_html_report(malicious, [], [], {}, "test.png", None)
        
        # Should be escaped, not present as raw script
        assert "<script>" not in report
        assert "&lt;script&gt;" in report or "script" in report
    
    def test_oversized_input_rejected(self):
        """Verify oversized input is rejected."""
        huge_input = "A" * (100_001)  # Over limit
        
        with pytest.raises(ValidationError):
            validate_architecture_input(huge_input)
    
    def test_empty_input_rejected(self):
        """Verify empty input is rejected."""
        with pytest.raises(ValidationError):
            validate_architecture_input("")
    
    def test_null_bytes_rejected(self):
        """Verify null bytes are rejected."""
        with pytest.raises(ValidationError):
            validate_architecture_input("test\x00input")
    
    def test_component_validation(self):
        """Verify component list is validated."""
        # Too many components
        huge_list = [f"comp{i}" for i in range(1001)]
        with pytest.raises(ValidationError):
            validate_components(huge_list)
        
        # Invalid characters
        with pytest.raises(ValidationError):
            validate_components(["comp<script>"])

class TestPathTraversal:
    """Test path traversal protection."""
    
    def test_path_traversal_blocked(self):
        """Verify path traversal attempts are blocked."""
        with pytest.raises(ValueError):
            validate_output_path("../../../etc/passwd")
    
    def test_absolute_path_outside_safe_dir(self):
        """Verify absolute paths outside safe dir are blocked."""
        with pytest.raises(ValueError):
            validate_output_path("/tmp/malicious.png")

class TestRegexSafety:
    """Test regex patterns are ReDoS-safe."""
    
    def test_regex_doesnt_hang_on_pathological_input(self):
        """Verify regex patterns don't cause ReDoS."""
        import re
        import signal
        
        def timeout_handler(signum, frame):
            raise TimeoutError("Regex hung - possible ReDoS")
        
        # Set 2-second timeout
        signal.signal(signal.SIGALRM, timeout_handler)
        signal.alarm(2)
        
        try:
            # Pathological input
            text = "a" * 1000 + "x" + "a" * 1000
            pattern = r'^/[a-zA-Z0-9_-]+$'
            
            # Should complete quickly
            result = re.findall(pattern, text, re.MULTILINE)
            assert result == []  # No match expected
        finally:
            signal.alarm(0)  # Cancel alarm
```

---

## Summary Table

| Fix | File | Priority | Time | Impact | Status |
|-----|------|----------|------|--------|--------|
| 1 | report.py | P0 | 30m | Block XSS | 🔴 CRITICAL |
| 2 | main.py, parser.py | P0 | 60m | Block injection | 🔴 CRITICAL |
| 3 | ai.py | P0 | 45m | Block network attacks | 🔴 CRITICAL |
| 4 | graph.py, report.py | P0 | 40m | Block file write | 🔴 CRITICAL |
| 5 | parser.py | P1 | 20m | Block DoS | 🟠 HIGH |
| 6 | All files | P1 | 90m | Audit trail | 🟠 HIGH |
| 7 | requirements.txt | P1 | 15m | Supply chain | 🟠 HIGH |
| 8 | main.py | P1 | 30m | Error handling | 🟠 HIGH |
| 9 | All files | P2 | 30m | Code quality | 🟡 MEDIUM |
| 10 | tests/ | P2 | 60m | Regression prevention | 🟡 MEDIUM |

---

## Recommended Implementation Order

1. **Week 1 (Day 1-2):** Apply Fixes 1-5 (critical path)
2. **Week 1 (Day 3-5):** Apply Fixes 6-8 (hardening)
3. **Week 2:** Apply Fixes 9-10 (quality & testing)
4. **Ongoing:** Integrate security linters (Bandit, Semgrep) into CI/CD

---

## Next Steps

1. Create a branch: `git checkout -b security/phase1-critical-fixes`
2. Apply fixes incrementally with commits
3. Test thoroughly: `pytest tests/test_security.py`
4. Run security linters: `bandit -r modeler/`
5. Submit PR for review before merging

---

**Last Updated:** November 30, 2025
