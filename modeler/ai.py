import requests
import os
import logging
from typing import Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Load configuration from environment variables
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "gemma2")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "30"))
OLLAMA_VERIFY_SSL = os.getenv("OLLAMA_VERIFY_SSL", "true").lower() == "true"
OLLAMA_API_KEY = os.getenv("OLLAMA_API_KEY", "")

# Security constraints
MAX_PROMPT_LENGTH = 50_000  # 50 KB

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
        
        # Warn if using HTTP with non-localhost
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
            logger.warning("Using unencrypted HTTP to remote Ollama instance (not recommended)")
        
        return url
    except Exception as e:
        if isinstance(e, ValueError):
            raise
        raise ValueError(f"Invalid Ollama URL: {e}")

def ollama_chat(prompt: str, model: str = OLLAMA_MODEL, timeout: int = OLLAMA_TIMEOUT) -> str:
    """
    Send a chat request to Ollama with security hardening.
    
    Args:
        prompt: The query to send (must be < 50KB).
        model: The Ollama model to use.
        timeout: Request timeout in seconds.
    
    Returns:
        The model's response text.
    
    Raises:
        ValueError: If prompt exceeds size limits or Ollama URL is invalid.
        requests.Timeout: If Ollama doesn't respond within timeout.
        requests.ConnectionError: If Ollama is unreachable.
    """
    
    # Validate prompt size
    if len(prompt) > MAX_PROMPT_LENGTH:
        raise ValueError(f"Prompt too large ({len(prompt)} > {MAX_PROMPT_LENGTH} bytes)")
    
    # Validate URL
    url = validate_ollama_url(OLLAMA_URL)
    chat_url = f"{url}/api/chat"
    
    payload = {
        "model": model,
        "messages": [
            {"role": "user", "content": prompt}
        ],
        "stream": False
    }
    
    # Build headers
    headers = {
        "User-Agent": "ThreatModeler/1.0",
        "Content-Type": "application/json"
    }
    
    # Add API key if configured
    if OLLAMA_API_KEY:
        headers["Authorization"] = f"Bearer {OLLAMA_API_KEY}"
    
    try:
        logger.debug("Sending request to Ollama: %s", url)
        
        resp = requests.post(
            chat_url,
            json=payload,
            timeout=timeout,  # Prevent infinite hangs
            verify=OLLAMA_VERIFY_SSL,  # Verify HTTPS certificates
            headers=headers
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
    except Exception as e:
        logger.error("Ollama error: %s", str(e))
        raise


def refine_threats_with_ollama(threat_model: Dict) -> Optional[str]:
    """
    Refine STRIDE threat model using Ollama LLM.
    
    Args:
        threat_model: Structured STRIDE threat model dict.
    
    Returns:
        LLM refinement text, or None if refinement fails.
    """
    try:
        import json
        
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
