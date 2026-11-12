import re
from typing import Dict, Any, List

URGENCY_TOKENS = {
    "urgent", "immediately", "immediate", "suspended", "locked", "action required",
    "within 24 hours", "account terminated", "unauthorized", "security alert", "expire"
}

CREDENTIAL_TOKENS = {
    "password", "passcode", "credentials", "login", "verify", "identity",
    "ssn", "social security", "pin", "otp", "authentication", "reset"
}

FINANCIAL_TOKENS = {
    "invoice", "wire transfer", "payment", "bank", "billing", "declined",
    "refund", "payroll", "crypto", "bitcoin", "wallet"
}

def clean_text(text: str) -> str:
    """Normalize raw text for TF-IDF vectorization."""
    if not text:
        return ""
    # Normalize whitespace
    text = re.sub(r"\s+", " ", text)
    # Mask raw URLs with a uniform token
    text = re.sub(r"https?://[^\s]+", " __URL__ ", text)
    # Mask IP addresses
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " __IP_ADDR__ ", text)
    # Mask email addresses
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", " __EMAIL__ ", text)
    return text.strip().lower()

def extract_structural_features(subject: str, body: str, links: List[Dict[str, str]] = None) -> Dict[str, Any]:
    """Extract lexical and structural indicators from email components."""
    combined = f"{subject} {body}".lower()
    links = links or []
    
    urgency_count = sum(1 for token in URGENCY_TOKENS if token in combined)
    credential_count = sum(1 for token in CREDENTIAL_TOKENS if token in combined)
    financial_count = sum(1 for token in FINANCIAL_TOKENS if token in combined)
    
    ip_link_count = 0
    mismatch_count = 0
    for l in links:
        href = l.get("href", "")
        text = l.get("text", "")
        if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", href):
            ip_link_count += 1
        if "http" in text and href and text != href:
            mismatch_count += 1
            
    return {
        "urgency_count": urgency_count,
        "credential_count": credential_count,
        "financial_count": financial_count,
        "url_count": len(links),
        "ip_link_count": ip_link_count,
        "mismatch_count": mismatch_count,
    }

