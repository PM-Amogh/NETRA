"""
AI Security Assistant - Core Orchestrator
A comprehensive locally-deployed security analysis AI with memory and pattern recognition
"""

import json
import os
import subprocess
from datetime import datetime
from pathlib import Path
import hashlib
from typing import Dict, List, Tuple, Any
import requests
from collections import defaultdict
import re

class SecurityMemoryBank:
    """Long-term memory system for pattern recognition and learning"""
    
    def __init__(self, memory_dir="./security_memory"):
        self.memory_dir = Path(memory_dir)
        self.memory_dir.mkdir(exist_ok=True)
        
        # Memory categories
        self.vulnerability_patterns = self.memory_dir / "vulnerability_patterns.json"
        self.exploit_signatures = self.memory_dir / "exploit_signatures.json"
        self.network_anomalies = self.memory_dir / "network_anomalies.json"
        self.malware_behaviors = self.memory_dir / "malware_behaviors.json"
        self.crypto_weaknesses = self.memory_dir / "crypto_weaknesses.json"
        self.ctf_solutions = self.memory_dir / "ctf_solutions.json"
        self.bug_bounty_findings = self.memory_dir / "bug_bounty_findings.json"
        self.code_issues = self.memory_dir / "code_issues.json"
        
        self._initialize_memory()
    
    def _initialize_memory(self):
        """Initialize memory files if they don't exist"""
        defaults = {
            self.vulnerability_patterns: {"patterns": [], "metadata": {}},
            self.exploit_signatures: {"signatures": [], "success_rate": {}},
            self.network_anomalies: {"anomalies": [], "detection_rules": []},
            self.malware_behaviors: {"behaviors": [], "iocs": []},
            self.crypto_weaknesses: {"weaknesses": [], "algorithms": {}},
            self.ctf_solutions: {"solutions": [], "techniques": []},
            self.bug_bounty_findings: {"findings": [], "patterns": []},
            self.code_issues: {"issues": [], "cwe_mappings": {}}
        }
        
        for path, default_data in defaults.items():
            if not path.exists():
                with open(path, 'w') as f:
                    json.dump(default_data, f, indent=2)
    
    def store_vulnerability(self, vuln_type: str, pattern: str, severity: str, context: Dict):
        """Store vulnerability pattern for future recognition"""
        data = self._load_json(self.vulnerability_patterns)
        data["patterns"].append({
            "type": vuln_type,
            "pattern": pattern,
            "severity": severity,
            "context": context,
            "timestamp": datetime.now().isoformat(),
            "confidence": 0.7
        })
        self._save_json(self.vulnerability_patterns, data)
    
    def store_exploit(self, exploit_type: str, technique: str, success_rate: float, notes: str):
        """Store exploit signature and success metrics"""
        data = self._load_json(self.exploit_signatures)
        exploit_id = hashlib.md5(f"{exploit_type}{technique}".encode()).hexdigest()[:8]
        data["signatures"].append({
            "id": exploit_id,
            "type": exploit_type,
            "technique": technique,
            "notes": notes,
            "timestamp": datetime.now().isoformat()
        })
        data["success_rate"][exploit_id] = success_rate
        self._save_json(self.exploit_signatures, data)
    
    def store_ctf_solution(self, challenge_name: str, category: str, solution: str, techniques: List[str]):
        """Store CTF solution for pattern matching"""
        data = self._load_json(self.ctf_solutions)
        data["solutions"].append({
            "name": challenge_name,
            "category": category,
            "solution": solution,
            "techniques": techniques,
            "timestamp": datetime.now().isoformat()
        })
        self._save_json(self.ctf_solutions, data)
    
    def store_bug_bounty(self, target: str, vuln_type: str, severity: str, description: str, impact: str):
        """Store bug bounty finding for pattern analysis"""
        data = self._load_json(self.bug_bounty_findings)
        data["findings"].append({
            "target": target,
            "type": vuln_type,
            "severity": severity,
            "description": description,
            "impact": impact,
            "timestamp": datetime.now().isoformat()
        })
        self._save_json(self.bug_bounty_findings, data)
    
    def find_similar_vulnerabilities(self, query: str, threshold=0.6) -> List[Dict]:
        """Find similar vulnerability patterns using similarity matching"""
        data = self._load_json(self.vulnerability_patterns)
        results = []
        
        for pattern in data["patterns"]:
            similarity = self._similarity_score(query, pattern["pattern"])
            if similarity >= threshold:
                results.append({**pattern, "similarity": similarity})
        
        return sorted(results, key=lambda x: x["similarity"], reverse=True)
    
    def find_similar_exploits(self, exploit_type: str) -> List[Dict]:
        """Find similar exploits by type"""
        data = self._load_json(self.exploit_signatures)
        return [sig for sig in data["signatures"] if exploit_type.lower() in sig["type"].lower()]
    
    def get_ctf_techniques(self) -> Dict[str, List[str]]:
        """Get all techniques used in solved CTFs"""
        data = self._load_json(self.ctf_solutions)
        techniques = defaultdict(list)
        for solution in data["solutions"]:
            for technique in solution["techniques"]:
                techniques[solution["category"]].append(technique)
        return dict(techniques)
    
    def get_bug_bounty_patterns(self) -> Dict[str, int]:
        """Get frequency of vulnerability types found in bug bounties"""
        data = self._load_json(self.bug_bounty_findings)
        patterns = defaultdict(int)
        for finding in data["findings"]:
            patterns[finding["type"]] += 1
        return dict(sorted(patterns.items(), key=lambda x: x[1], reverse=True))
    
    def _similarity_score(self, text1: str, text2: str) -> float:
        """Simple string similarity scoring"""
        text1_words = set(text1.lower().split())
        text2_words = set(text2.lower().split())
        
        if not text1_words or not text2_words:
            return 0.0
        
        intersection = len(text1_words & text2_words)
        union = len(text1_words | text2_words)
        return intersection / union if union > 0 else 0.0
    
    def _load_json(self, path: Path) -> Dict:
        """Load JSON file safely"""
        if path.exists():
            with open(path, 'r') as f:
                return json.load(f)
        return {}
    
    def _save_json(self, path: Path, data: Dict):
        """Save JSON file safely"""
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)


class SecurityToolkit:
    """Integration of various security analysis tools"""
    
    def __init__(self):
        self.installed_tools = self._check_tools()
    
    def _check_tools(self) -> Dict[str, bool]:
        """Check which security tools are installed"""
        tools = {
            'semgrep': self._check_command('semgrep --version'),
            'nmap': self._check_command('nmap --version'),
            'sqlmap': self._check_command('sqlmap --version'),
            'nikto': self._check_command('nikto -version'),
            'metasploit': self._check_command('msfconsole --version'),
            'ghidra': self._check_command('ghidra_analyze'),
            'radare2': self._check_command('r2 --version'),
            'john': self._check_command('john --version'),
            'hashcat': self._check_command('hashcat --version'),
            'wireshark': self._check_command('tshark --version'),
            'burpsuite': self._check_command('burpsuite'),
            'ffuf': self._check_command('ffuf -version'),
            'nuclei': self._check_command('nuclei --version'),
        }
        return tools
    
    def _check_command(self, command: str) -> bool:
        """Check if a command exists"""
        try:
            subprocess.run(command.split(), capture_output=True, timeout=2)
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    def analyze_code(self, code_path: str) -> Dict:
        """Analyze code for vulnerabilities using Semgrep"""
        if not self.installed_tools.get('semgrep'):
            return {"status": "semgrep not installed", "install": "pip install semgrep"}
        
        try:
            result = subprocess.run(
                ['semgrep', '--json', code_path],
                capture_output=True,
                text=True,
                timeout=30
            )
            return json.loads(result.stdout) if result.stdout else {"findings": []}
        except Exception as e:
            return {"error": str(e)}
    
    def scan_network(self, target: str) -> Dict:
        """Network scanning using nmap"""
        if not self.installed_tools.get('nmap'):
            return {"status": "nmap not installed", "install": "sudo apt-get install nmap"}
        
        try:
            result = subprocess.run(
                ['nmap', '-sV', '-sC', target, '-oX', '-'],
                capture_output=True,
                text=True,
                timeout=60
            )
            return {"output": result.stdout, "target": target}
        except Exception as e:
            return {"error": str(e)}
    
    def test_sql_injection(self, url: str) -> Dict:
        """Test for SQL injection vulnerabilities"""
        if not self.installed_tools.get('sqlmap'):
            return {"status": "sqlmap not installed", "install": "pip install sqlmap"}
        
        try:
            result = subprocess.run(
                ['sqlmap', '-u', url, '--batch', '--risk=1', '--level=1'],
                capture_output=True,
                text=True,
                timeout=60
            )
            return {"output": result.stdout, "target": url}
        except Exception as e:
            return {"error": str(e)}
    
    def web_fuzzing(self, url: str, wordlist: str = "/usr/share/wordlists/common.txt") -> Dict:
        """Web fuzzing using ffuf"""
        if not self.installed_tools.get('ffuf'):
            return {"status": "ffuf not installed", "install": "go install github.com/ffuf/ffuf@latest"}
        
        try:
            result = subprocess.run(
                ['ffuf', '-u', url, '-w', wordlist, '-v'],
                capture_output=True,
                text=True,
                timeout=120
            )
            return {"output": result.stdout}
        except Exception as e:
            return {"error": str(e)}


class OllamaSecurityAI:
    """Main AI interface using Ollama"""
    
    def __init__(self, model="mistral", ollama_url="http://localhost:11434"):
        self.model = model
        self.ollama_url = ollama_url
        self.memory = SecurityMemoryBank()
        self.toolkit = SecurityToolkit()
        self.check_ollama()
    
    def check_ollama(self):
        """Check if Ollama is running"""
        try:
            response = requests.get(f"{self.ollama_url}/api/tags", timeout=2)
            if response.status_code == 200:
                print(f"✓ Ollama is running")
                models = response.json().get('models', [])
                print(f"✓ Available models: {[m['name'] for m in models]}")
            else:
                print("⚠ Ollama is not responding properly")
        except requests.exceptions.ConnectionError:
            print("✗ Ollama is not running!")
            print("Start Ollama with: ollama serve")
    
    def query_with_context(self, question: str, context_type: str = "general") -> str:
        """Query the LLM with security context"""
        
        # Build context based on type
        context = self._build_context(context_type, question)
        
        # Construct prompt
        prompt = f"""You are an expert cybersecurity researcher and penetration tester with deep knowledge in:
- Vulnerability Research and Exploitation
- Network Security and Scanning
- Web Security Auditing
- Cryptanalysis
- Malware Analysis
- Secure Coding Practices
- CTF Challenge Solving
- Bug Bounty Hunting

Context from your memory:
{context}

Question: {question}

Provide a detailed, technical response with:
1. Direct answer
2. Step-by-step explanation
3. Code examples if relevant
4. Security implications
5. Tools and techniques to use
6. Common pitfalls to avoid"""

        try:
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "temperature": 0.7,
                    "top_k": 40,
                    "top_p": 0.9
                },
                timeout=120
            )
            
            if response.status_code == 200:
                return response.json()['response']
            else:
                return f"Error: {response.status_code} - {response.text}"
        
        except Exception as e:
            return f"Error querying Ollama: {str(e)}"
    
    def _build_context(self, context_type: str, question: str) -> str:
        """Build contextual information from memory"""
        context_parts = []
        
        if context_type in ["vulnerability", "general"]:
            similar_vulns = self.memory.find_similar_vulnerabilities(question, threshold=0.5)
            if similar_vulns:
                context_parts.append("Similar vulnerabilities found:")
                for vuln in similar_vulns[:3]:
                    context_parts.append(f"  - {vuln['type']}: {vuln['pattern']}")
        
        if context_type in ["exploit", "general"]:
            similar_exploits = self.memory.find_similar_exploits(question)
            if similar_exploits:
                context_parts.append("Related exploits:")
                for exp in similar_exploits[:3]:
                    context_parts.append(f"  - {exp['type']}: {exp['technique']}")
        
        if context_type in ["ctf", "general"]:
            techniques = self.memory.get_ctf_techniques()
            if techniques:
                context_parts.append("CTF techniques in memory:")
                for cat, techs in list(techniques.items())[:3]:
                    context_parts.append(f"  - {cat}: {', '.join(set(techs)[:3])}")
        
        if context_type in ["bug_bounty", "general"]:
            patterns = self.memory.get_bug_bounty_patterns()
            if patterns:
                context_parts.append("Bug bounty vulnerability frequency:")
                for vuln_type, count in list(patterns.items())[:3]:
                    context_parts.append(f"  - {vuln_type}: {count} findings")
        
        return "\n".join(context_parts) if context_parts else "No prior context available"
    
    def analyze_vulnerability(self, description: str, severity: str = "unknown") -> str:
        """Analyze a vulnerability in detail"""
        response = self.query_with_context(
            f"Analyze this vulnerability: {description}",
            "vulnerability"
        )
        
        # Store in memory
        self.memory.store_vulnerability(
            vuln_type="analyzed",
            pattern=description[:100],
            severity=severity,
            context={"full_description": description}
        )
        
        return response
    
    def explain_exploit(self, exploit_type: str, target_vuln: str) -> str:
        """Explain how to exploit a vulnerability"""
        response = self.query_with_context(
            f"How to exploit {exploit_type} vulnerability in {target_vuln}? Provide step-by-step technical details.",
            "exploit"
        )
        
        # Store in memory
        self.memory.store_exploit(
            exploit_type=exploit_type,
            technique=target_vuln,
            success_rate=0.0,  # Will be updated by user
            notes=response[:200]
        )
        
        return response
    
    def ctf_hint(self, challenge_name: str, category: str, stuck_at: str) -> str:
        """Get hints for CTF challenges"""
        response = self.query_with_context(
            f"CTF Challenge: {challenge_name} ({category}). I'm stuck at: {stuck_at}. Give me hints and techniques without spoiling the solution.",
            "ctf"
        )
        return response
    
    def bug_bounty_assistant(self, target: str, scope: str) -> str:
        """Assist with bug bounty hunting on a specific target"""
        response = self.query_with_context(
            f"Target: {target}. Scope: {scope}. What are the most likely vulnerabilities? How should I prioritize my reconnaissance and testing?",
            "bug_bounty"
        )
        return response
    
    def code_audit(self, code: str, language: str) -> str:
        """Audit code for security issues"""
        response = self.query_with_context(
            f"Audit this {language} code for security issues:\n{code[:1000]}...",
            "general"
        )
        return response
    
    def network_analysis(self, scan_result: str) -> str:
        """Analyze network scan results"""
        response = self.query_with_context(
            f"Analyze these network scan results:\n{scan_result[:1000]}",
            "general"
        )
        return response
    
    def crypto_weakness_analyzer(self, crypto_algorithm: str, implementation: str = "") -> str:
        """Analyze cryptographic weaknesses"""
        response = self.query_with_context(
            f"Analyze weaknesses in {crypto_algorithm} {implementation}. Include known attacks and exploitations.",
            "general"
        )
        return response
    
    def malware_analyst(self, behavior_description: str) -> str:
        """Analyze malware behavior"""
        response = self.query_with_context(
            f"Analyze this malware behavior: {behavior_description}. What family could it belong to? What IOCs should we track?",
            "general"
        )
        return response


def main():
    """Demo and testing"""
    print("=" * 60)
    print("AI SECURITY ASSISTANT - LOCAL DEPLOYMENT")
    print("=" * 60)
    
    # Initialize
    ai = OllamaSecurityAI(model="mistral")
    
    print("\n[*] Checking security tools...")
    for tool, installed in ai.toolkit.installed_tools.items():
        status = "✓" if installed else "✗"
        print(f"  {status} {tool}")
    
    print("\n[*] Memory bank initialized")
    print(f"  - Vulnerability patterns database")
    print(f"  - Exploit signatures database")
    print(f"  - CTF solutions database")
    print(f"  - Bug bounty findings database")
    print(f"  - And more...")
    
    # Example queries
    print("\n" + "=" * 60)
    print("EXAMPLE QUERIES")
    print("=" * 60)
    
    examples = [
        ("vulnerability", "What are the common OWASP Top 10 vulnerabilities?"),
        ("ctf", "Give me tips for solving reverse engineering CTF challenges"),
        ("bug_bounty", "What should I look for when testing a web application for vulnerabilities?"),
    ]
    
    for context, query in examples:
        print(f"\n[?] {query}")
        print("[*] Querying AI with context...")
        response = ai.query_with_context(query, context)
        print(f"[!] {response[:300]}...")


if __name__ == "__main__":
    main()