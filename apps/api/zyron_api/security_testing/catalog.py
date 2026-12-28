"""Canonical catalogue for Z-yron's 41 security-testing techniques.

Catalogue presence is not a claim that a technique has an operational detector.
Each entry declares the analysis modes that can provide useful coverage.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal

AnalysisMode = Literal["sast", "dast", "api", "passive", "staging", "manual"]

@dataclass(frozen=True, slots=True)
class Technique:
    id: int
    name: str
    category: str
    modes: tuple[AnalysisMode, ...]
    status: Literal["implemented", "planned"]

TECHNIQUES: tuple[Technique, ...] = (
    Technique(1, "SQL Injection (SQLi)", "Injection Detection", ("sast", "dast", "api"), "implemented"),
    Technique(2, "Cross-Site Scripting (XSS)", "Script & Browser Security", ("sast", "dast"), "implemented"),
    Technique(3, "Cross-Site Request Forgery (CSRF)", "Script & Browser Security", ("sast", "dast"), "planned"),
    Technique(4, "Server-Side Request Forgery (SSRF)", "Server Security", ("sast", "dast", "passive"), "implemented"),
    Technique(5, "Remote Code Execution (RCE)", "Server Security", ("sast", "staging"), "implemented"),
    Technique(6, "Local File Inclusion (LFI)", "Server Security", ("sast", "staging"), "implemented"),
    Technique(7, "Remote File Inclusion (RFI)", "Server Security", ("sast", "staging"), "planned"),
    Technique(8, "Directory Traversal", "Server Security", ("sast", "staging"), "implemented"),
    Technique(9, "XML External Entity (XXE)", "Injection Detection", ("sast", "staging"), "implemented"),
    Technique(10, "NoSQL Injection", "Injection Detection", ("sast", "api"), "implemented"),
    Technique(11, "OS Command Injection", "Server Security", ("sast", "staging"), "implemented"),
    Technique(12, "Server-Side Template Injection (SSTI)", "Injection Detection", ("sast", "staging"), "implemented"),
    Technique(13, "Insecure Deserialization", "Other", ("sast", "staging"), "implemented"),
    Technique(14, "HTTP Request Smuggling", "HTTP Security", ("dast", "staging"), "planned"),
    Technique(15, "HTTP Response Splitting", "HTTP Security", ("sast", "dast"), "planned"),
    Technique(16, "IDOR", "Access Control", ("sast", "api", "staging"), "planned"),
    Technique(17, "Broken Access Control", "Access Control", ("sast", "api"), "planned"),
    Technique(18, "Authentication Bypass", "Authentication Security", ("sast", "api", "staging"), "planned"),
    Technique(19, "Session Hijacking", "Authentication Security", ("sast", "dast", "passive"), "planned"),
    Technique(20, "Session Fixation", "Authentication Security", ("sast", "dast"), "planned"),
    Technique(21, "JWT Attacks", "Authentication Security", ("sast", "api"), "implemented"),
    Technique(22, "OAuth Misconfiguration", "Authentication Security", ("sast", "api"), "planned"),
    Technique(23, "CORS Misconfiguration", "Script & Browser Security", ("sast", "dast", "passive"), "implemented"),
    Technique(24, "Clickjacking", "Script & Browser Security", ("sast", "dast", "passive"), "planned"),
    Technique(25, "Open Redirect", "Other", ("sast", "dast"), "implemented"),
    Technique(26, "Host Header Injection", "HTTP Security", ("sast", "dast"), "planned"),
    Technique(27, "File Upload Vulnerability", "Other", ("sast", "staging"), "planned"),
    Technique(28, "Mass Assignment", "Application Logic", ("sast", "api"), "planned"),
    Technique(29, "Parameter Tampering", "Application Logic", ("api", "staging"), "planned"),
    Technique(30, "Prototype Pollution", "Script & Browser Security", ("sast", "staging"), "planned"),
    Technique(31, "DOM-Based XSS", "Script & Browser Security", ("sast", "dast"), "implemented"),
    Technique(32, "GraphQL Injection", "Injection Detection", ("sast", "api"), "planned"),
    Technique(33, "API Security Exploitation", "API Security", ("sast", "api", "staging"), "planned"),
    Technique(34, "Web Cache Poisoning", "Infrastructure", ("dast", "staging", "passive"), "planned"),
    Technique(35, "Web Cache Deception", "Infrastructure", ("dast", "staging"), "planned"),
    Technique(36, "Subdomain Takeover", "Infrastructure", ("passive", "manual"), "planned"),
    Technique(37, "Race Condition", "Application Logic", ("sast", "staging"), "planned"),
    Technique(38, "Business Logic Vulnerability", "Application Logic", ("sast", "api", "manual"), "planned"),
    Technique(39, "Privilege Escalation", "Access Control", ("sast", "api", "staging"), "planned"),
    Technique(40, "Information Disclosure", "Other", ("sast", "dast", "passive"), "implemented"),
    Technique(41, "DNS Rebinding", "Infrastructure", ("passive", "staging"), "planned"),
)

TECHNIQUE_BY_ID = {item.id: item for item in TECHNIQUES}

def catalogue_payload() -> list[dict[str, object]]:
    return [
        {"id": item.id, "name": item.name, "category": item.category,
         "modes": list(item.modes), "status": item.status}
        for item in TECHNIQUES
    ]
