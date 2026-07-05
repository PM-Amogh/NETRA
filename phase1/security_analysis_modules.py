"""
Specialized Security Analysis Modules
Focused modules for vulnerability research, exploit analysis, and pattern recognition
"""

import re
import json
from typing import Dict, List, Tuple
from dataclasses import dataclass
from enum import Enum


class VulnerabilityType(Enum):
    """Common vulnerability classifications"""
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    CSRF = "Cross-Site Request Forgery"
    INSECURE_DESERIALIZATION = "Insecure Deserialization"
    WEAK_CRYPTO = "Weak Cryptography"
    AUTHENTICATION_BYPASS = "Authentication Bypass"
    AUTHORIZATION_BYPASS = "Authorization Bypass"
    PATH_TRAVERSAL = "Path Traversal"
    COMMAND_INJECTION = "Command Injection"
    XXE = "XML External Entity"
    RCE = "Remote Code Execution"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    INSECURE_CONFIG = "Insecure Configuration"
    BUFFER_OVERFLOW = "Buffer Overflow"
    USE_AFTER_FREE = "Use After Free"
    RACE_CONDITION = "Race Condition"


@dataclass
class VulnerabilitySignature:
    """Signature for recognizing vulnerabilities"""
    name: str
    patterns: List[str]
    cwe_ids: List[int]
    severity: str
    detection_methods: List[str]


class VulnerabilityDetector:
    """Advanced vulnerability pattern detector"""
    
    def __init__(self):
        self.signatures = self._load_signatures()
        self.pattern_cache = {}
    
    def _load_signatures(self) -> Dict[str, VulnerabilitySignature]:
        """Load vulnerability signatures"""
        return {
            "sql_injection": VulnerabilitySignature(
                name="SQL Injection",
                patterns=[
                    r"(?i)(select|insert|update|delete|drop|union|exec|execute).*(?:from|where|into)",
                    r"(?i)'.*or.*'.*=.*'",
                    r"(?i)(?:;|--|\#|\*|\#\*)",
                    r"(?i)(?:union.*select|select.*from.*where)",
                ],
                cwe_ids=[89],
                severity="critical",
                detection_methods=["pattern_matching", "semantic_analysis", "behavioral_testing"]
            ),
            "xss": VulnerabilitySignature(
                name="Cross-Site Scripting",
                patterns=[
                    r"(?i)<script[^>]*>.*?</script>",
                    r"(?i)javascript:",
                    r"(?i)on\w+\s*=",
                    r"(?i)<svg.*?onload",
                    r"(?i)eval\s*\(",
                ],
                cwe_ids=[79],
                severity="high",
                detection_methods=["source_tracking", "payload_injection", "dom_analysis"]
            ),
            "command_injection": VulnerabilitySignature(
                name="Command Injection",
                patterns=[
                    r"(?i)(?:system|exec|shell_exec|passthru|eval)\s*\(",
                    r"(?i)(?:\$\(|`|\||&{1,2}|;)",
                    r"(?i)(?:cat|ls|rm|wget|curl)\s+",
                ],
                cwe_ids=[78],
                severity="critical",
                detection_methods=["command_execution_tracking", "input_validation_analysis"]
            ),
            "xxe": VulnerabilitySignature(
                name="XML External Entity",
                patterns=[
                    r"(?i)<!DOCTYPE.*\[",
                    r"(?i)<!ENTITY.*SYSTEM",
                    r"(?i)<\?xml.*encoding",
                ],
                cwe_ids=[611],
                severity="high",
                detection_methods=["xml_parsing_analysis", "entity_expansion_testing"]
            ),
            "path_traversal": VulnerabilitySignature(
                name="Path Traversal",
                patterns=[
                    r"(?i)(?:\.\./|\.\.\\)",
                    r"(?i)(?:%2e%2e/|%252e%252e)",
                    r"(?i)(?:/etc/passwd|/windows/win\.ini)",
                ],
                cwe_ids=[22],
                severity="high",
                detection_methods=["path_validation", "canonicalization_analysis"]
            ),
        }
    
    def detect_in_code(self, code: str) -> List[Dict]:
        """Detect vulnerabilities in source code"""
        findings = []
        
        for vuln_type, signature in self.signatures.items():
            for i, pattern in enumerate(signature.patterns):
                try:
                    matches = re.finditer(pattern, code, re.MULTILINE)
                    for match in matches:
                        line_num = code[:match.start()].count('\n') + 1
                        findings.append({
                            "type": signature.name,
                            "line": line_num,
                            "pattern": match.group(0),
                            "cwe": signature.cwe_ids,
                            "severity": signature.severity,
                            "context": self._get_context(code, match.start(), match.end())
                        })
                except Exception as e:
                    pass
        
        return self._deduplicate_findings(findings)
    
    def _get_context(self, text: str, start: int, end: int, lines: int = 2) -> str:
        """Get context around a match"""
        lines_before = text[:start].split('\n')[-lines:]
        lines_after = text[end:].split('\n')[:lines]
        return '\n'.join(lines_before + [text[start:end]] + lines_after)
    
    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """Remove duplicate findings"""
        seen = set()
        unique = []
        
        for finding in findings:
            key = (finding['type'], finding['line'])
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        
        return unique
    
    def assess_severity(self, vuln_type: str, context: str) -> str:
        """Assess vulnerability severity based on context"""
        if vuln_type in ["Remote Code Execution", "SQL Injection", "XXE"]:
            return "critical"
        elif vuln_type in ["Cross-Site Scripting", "Path Traversal", "Authentication Bypass"]:
            return "high"
        elif vuln_type in ["Information Disclosure", "Race Condition"]:
            return "medium"
        return "low"


class ExploitChainBuilder:
    """Build and analyze exploit chains"""
    
    def __init__(self):
        self.chains = {}
        self.load_common_chains()
    
    def load_common_chains(self):
        """Load common exploit chains"""
        self.chains = {
            "sql_to_rce": {
                "step_1": "Identify SQL injection vulnerability",
                "step_2": "Enumerate database user privileges",
                "step_3": "Execute INTO OUTFILE to write files",
                "step_4": "Upload webshell via file write",
                "step_5": "Execute arbitrary code through webshell",
                "tools": ["sqlmap", "manual_testing"],
                "risk": "critical"
            },
            "xss_to_account_takeover": {
                "step_1": "Find reflected or stored XSS",
                "step_2": "Craft payload to steal session cookies",
                "step_3": "Inject payload into vulnerable parameter",
                "step_4": "Harvest victim's session token",
                "step_5": "Hijack account using stolen session",
                "tools": ["burpsuite", "xsshunter"],
                "risk": "high"
            },
            "open_redirect_to_phishing": {
                "step_1": "Identify open redirect vulnerability",
                "step_2": "Craft redirect URL to phishing site",
                "step_3": "Distribute malicious link",
                "step_4": "Capture credentials from phishing",
                "tools": ["manual_crafting"],
                "risk": "medium"
            },
            "authentication_bypass_privilege_escalation": {
                "step_1": "Bypass authentication (credentials not needed)",
                "step_2": "Find privilege escalation vector",
                "step_3": "Elevate to admin/root",
                "step_4": "Achieve system compromise",
                "tools": ["custom_scripts", "metasploit"],
                "risk": "critical"
            }
        }
    
    def build_chain(self, initial_vuln: str, target: str) -> Dict:
        """Build an exploit chain from initial vulnerability"""
        chain = {
            "initial_vulnerability": initial_vuln,
            "target": target,
            "steps": [],
            "tools_needed": set(),
            "estimated_risk": "unknown",
            "time_estimate": "variable"
        }
        
        # Match against known chains
        for chain_name, chain_data in self.chains.items():
            if initial_vuln.lower() in chain_name.lower():
                chain["steps"] = [chain_data[k] for k in sorted(chain_data.keys()) if k.startswith("step_")]
                chain["tools_needed"] = set(chain_data.get("tools", []))
                chain["estimated_risk"] = chain_data.get("risk", "unknown")
                break
        
        return chain
    
    def analyze_chain_feasibility(self, chain: Dict, target_info: Dict) -> Dict:
        """Analyze if an exploit chain is feasible against a target"""
        feasibility = {
            "chain": chain,
            "feasible": True,
            "obstacles": [],
            "mitigations": [],
            "success_probability": 0.0
        }
        
        # Check for common protections
        if target_info.get("waf"):
            feasibility["obstacles"].append("Web Application Firewall present")
            feasibility["success_probability"] -= 0.2
        
        if target_info.get("https"):
            feasibility["success_probability"] += 0.1
        
        if target_info.get("csp"):
            feasibility["obstacles"].append("Content Security Policy in place")
            feasibility["success_probability"] -= 0.15
        
        feasibility["success_probability"] = max(0.0, min(1.0, 0.7 + feasibility["success_probability"]))
        
        return feasibility


class PatternRecognitionEngine:
    """Advanced pattern recognition for attack identification"""
    
    def __init__(self):
        self.patterns = self._initialize_patterns()
        self.attack_matrices = self._load_attack_matrices()
    
    def _initialize_patterns(self) -> Dict:
        """Initialize attack patterns"""
        return {
            "reconnaissance": [
                "whois lookup", "dns enumeration", "nmap scan",
                "shodan search", "google dork", "subdomain enumeration"
            ],
            "scanning": [
                "port scanning", "vulnerability scanning",
                "service enumeration", "os fingerprinting"
            ],
            "enumeration": [
                "user enumeration", "service enumeration",
                "directory brute force", "api enumeration"
            ],
            "exploitation": [
                "payload delivery", "privilege escalation",
                "code execution", "data exfiltration"
            ],
            "post_exploitation": [
                "lateral movement", "persistence", "data harvesting",
                "defense evasion"
            ]
        }
    
    def _load_attack_matrices(self) -> Dict:
        """Load MITRE ATT&CK-style matrices"""
        return {
            "initial_access": ["phishing", "supply_chain", "drive_by", "valid_accounts"],
            "execution": ["script_execution", "command_execution", "code_injection"],
            "persistence": ["new_account", "scheduled_task", "registry_modification"],
            "privilege_escalation": ["exploitation", "token_duplication", "service_escalation"],
            "defense_evasion": ["obfuscation", "code_signing", "dll_injection"],
            "credential_access": ["brute_force", "credential_dumping", "input_capture"],
            "discovery": ["system_info", "account_discovery", "network_mapping"],
            "lateral_movement": ["pass_the_hash", "pass_the_ticket", "ssh_hijacking"],
            "collection": ["screen_capture", "clipboard_data", "log_harvesting"],
            "exfiltration": ["data_compression", "encrypted_channel", "masquerading"],
            "command_control": ["dns", "http", "icmp"],
            "impact": ["data_destruction", "resource_denial", "service_shutdown"]
        }
    
    def identify_attack_pattern(self, indicators: List[str]) -> Dict:
        """Identify attack pattern from indicators"""
        matches = {
            "phase": None,
            "techniques": [],
            "confidence": 0.0,
            "recommended_response": []
        }
        
        indicator_str = " ".join(indicators).lower()
        
        for phase, techniques in self.attack_matrices.items():
            for technique in techniques:
                if technique.replace("_", " ") in indicator_str:
                    matches["techniques"].append(technique)
                    matches["phase"] = phase
        
        if matches["techniques"]:
            matches["confidence"] = len(matches["techniques"]) / len(self.attack_matrices)
        
        return matches


class CryptoWeaknessAnalyzer:
    """Analyze cryptographic implementations"""
    
    def __init__(self):
        self.weak_algorithms = {
            "MD5": {"severity": "critical", "reason": "Collision attacks found"},
            "SHA1": {"severity": "high", "reason": "Collision attacks possible"},
            "DES": {"severity": "critical", "reason": "Small key space (56-bit)"},
            "RC4": {"severity": "high", "reason": "Biases in key stream"},
            "ECB": {"severity": "high", "reason": "Deterministic encryption"},
            "CBC": {"severity": "medium", "reason": "Padding oracle attacks"},
            "SSL2.0": {"severity": "critical", "reason": "Multiple vulnerabilities"},
            "TLS1.0": {"severity": "high", "reason": "POODLE attack"},
        }
        self.weak_practices = self._load_weak_practices()
    
    def _load_weak_practices(self) -> Dict:
        """Load common weak cryptographic practices"""
        return {
            "hardcoded_keys": {
                "severity": "critical",
                "description": "Cryptographic keys hardcoded in source"
            },
            "weak_rng": {
                "severity": "critical",
                "description": "Using weak random number generation for keys"
            },
            "no_integrity": {
                "severity": "high",
                "description": "Encryption without message authentication"
            },
            "reused_nonce": {
                "severity": "critical",
                "description": "Reusing nonce/IV with same key"
            },
            "custom_crypto": {
                "severity": "high",
                "description": "Rolling own cryptographic implementation"
            }
        }
    
    def analyze_algorithm(self, algorithm: str) -> Dict:
        """Analyze a cryptographic algorithm"""
        analysis = {
            "algorithm": algorithm,
            "secure": True,
            "issues": [],
            "recommendations": []
        }
        
        if algorithm in self.weak_algorithms:
            analysis["secure"] = False
            info = self.weak_algorithms[algorithm]
            analysis["issues"].append({
                "severity": info["severity"],
                "description": info["reason"]
            })
        
        # Recommendations
        if "MD5" in algorithm or "SHA1" in algorithm:
            analysis["recommendations"].append("Use SHA-256 or SHA-3 instead")
        
        if "DES" in algorithm:
            analysis["recommendations"].append("Use AES-256 instead")
        
        if "ECB" in algorithm:
            analysis["recommendations"].append("Use CBC, GCM, or CTR mode instead")
        
        return analysis
    
    def check_implementation(self, code: str) -> List[Dict]:
        """Check code for crypto weaknesses"""
        issues = []
        
        # Check for weak algorithms
        weak_patterns = {
            r"(?i)md5": "MD5 detected - use SHA-256",
            r"(?i)sha1": "SHA1 detected - use SHA-256",
            r"(?i)des\(": "DES detected - use AES",
            r"(?i)ecb": "ECB mode detected - use CBC/GCM",
            r"(?i)random\(\)": "Weak RNG detected - use SecureRandom",
            r"(?i)hardcoded.*key": "Hardcoded key detected",
        }
        
        for pattern, message in weak_patterns.items():
            if re.search(pattern, code):
                issues.append({
                    "type": "weak_crypto",
                    "message": message,
                    "severity": "high"
                })
        
        return issues


class MalwareBehaviorAnalyzer:
    """Analyze malware behaviors and patterns"""
    
    def __init__(self):
        self.ioc_patterns = self._load_ioc_patterns()
        self.behavior_signatures = self._load_behaviors()
    
    def _load_ioc_patterns(self) -> Dict:
        """Load Indicator of Compromise patterns"""
        return {
            "ip_address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "domain": r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
            "md5_hash": r"\b[a-f0-9]{32}\b",
            "sha1_hash": r"\b[a-f0-9]{40}\b",
            "sha256_hash": r"\b[a-f0-9]{64}\b",
            "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "url": r"https?://[^\s]+",
        }
    
    def _load_behaviors(self) -> Dict:
        """Load malware behavior signatures"""
        return {
            "data_exfiltration": [
                "network_communication_c2",
                "file_compression",
                "encryption_usage"
            ],
            "persistence": [
                "registry_modification",
                "scheduled_task_creation",
                "service_installation"
            ],
            "privilege_escalation": [
                "token_impersonation",
                "exploit_execution",
                "admin_rights_check"
            ],
            "defense_evasion": [
                "process_injection",
                "anti_debugging",
                "anti_virtualization"
            ]
        }
    
    def extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """Extract IOCs from text"""
        iocs = {}
        
        for ioc_type, pattern in self.ioc_patterns.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                iocs[ioc_type] = list(set(matches))
        
        return iocs
    
    def identify_family(self, behaviors: List[str], iocs: Dict) -> Dict:
        """Attempt to identify malware family from behaviors and IOCs"""
        identification = {
            "probable_families": [],
            "behavior_classification": "",
            "confidence": 0.0,
            "iocs": iocs
        }
        
        # Analyze behavior patterns
        behavior_str = " ".join(behaviors).lower()
        
        for family_behavior, characteristics in self.behavior_signatures.items():
            match_count = sum(1 for char in characteristics if char.lower() in behavior_str)
            if match_count > 0:
                identification["probable_families"].append(family_behavior)
        
        return identification