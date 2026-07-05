"""
Interactive CLI for AI Security Assistant
User-friendly interface for all security analysis features
"""

import os
import sys
import json
from pathlib import Path
from datetime import datetime
from phase1.security_ai_core import OllamaSecurityAI, SecurityMemoryBank, SecurityToolkit
from phase1.security_analysis_modules import (
    VulnerabilityDetector, ExploitChainBuilder, PatternRecognitionEngine,
    CryptoWeaknessAnalyzer, MalwareBehaviorAnalyzer
)


class Colors:
    """ANSI color codes"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


class SecurityAssistantCLI:
    """Interactive command-line interface"""
    
    def __init__(self):
        self.ai = OllamaSecurityAI()
        self.vuln_detector = VulnerabilityDetector()
        self.exploit_builder = ExploitChainBuilder()
        self.pattern_engine = PatternRecognitionEngine()
        self.crypto_analyzer = CryptoWeaknessAnalyzer()
        self.malware_analyzer = MalwareBehaviorAnalyzer()
        self.memory = SecurityMemoryBank()
        self.toolkit = SecurityToolkit()
        self.running = True
    
    def print_banner(self):
        """Print application banner"""
        banner = f"""
{Colors.BOLD}{Colors.OKBLUE}
╔════════════════════════════════════════════════════════════════╗
║                                                                ║
║           AI SECURITY RESEARCH ASSISTANT v1.0                 ║
║                  Powered by Ollama + Local LLM                ║
║                                                                ║
║  Vulnerability Research • Exploit Development • Network Sec   ║
║  CTF Solutions • Bug Bounty Hunting • Code Auditing           ║
║                                                                ║
╚════════════════════════════════════════════════════════════════╝
{Colors.ENDC}
        """
        print(banner)
    
    def print_menu(self):
        """Print main menu"""
        menu = f"""
{Colors.BOLD}[MAIN MENU]{Colors.ENDC}

{Colors.OKGREEN}VULNERABILITY & EXPLOIT{Colors.ENDC}
  1. Analyze Vulnerability
  2. Build Exploit Chain
  3. Code Security Audit
  4. Vulnerability Pattern Search

{Colors.OKGREEN}NETWORK & SYSTEM SECURITY{Colors.ENDC}
  5. Network Security Analysis
  6. Network Scan (Nmap)
  7. Web Fuzzing
  8. Cryptographic Analysis

{Colors.OKGREEN}CTF & BUG BOUNTY{Colors.ENDC}
  9. CTF Challenge Helper
 10. Bug Bounty Assistant
 11. Web Security Testing
 12. SQL Injection Testing

{Colors.OKGREEN}MALWARE & THREAT ANALYSIS{Colors.ENDC}
 13. Malware Behavior Analysis
 14. IOC Extraction & Analysis
 15. Attack Pattern Identification
 16. Threat Intelligence

{Colors.OKGREEN}MEMORY & LEARNING{Colors.ENDC}
 17. View Learned Vulnerabilities
 18. View CTF Solutions
 19. View Bug Bounty Findings
 20. Clear Memory

{Colors.OKGREEN}UTILITY{Colors.ENDC}
 21. Check Installed Tools
 22. Query AI Directly
 23. Save Session
 24. Exit

{Colors.WARNING}Enter choice (1-24):{Colors.ENDC} """
        return menu
    
    def run(self):
        """Main loop"""
        self.print_banner()
        
        while self.running:
            try:
                choice = input(self.print_menu()).strip()
                self.handle_choice(choice)
            except KeyboardInterrupt:
                print(f"\n{Colors.WARNING}[!] Interrupted{Colors.ENDC}")
                self.running = False
            except Exception as e:
                print(f"{Colors.FAIL}[!] Error: {str(e)}{Colors.ENDC}")
    
    def handle_choice(self, choice: str):
        """Route user choice to appropriate function"""
        routes = {
            "1": self.analyze_vulnerability,
            "2": self.build_exploit_chain,
            "3": self.code_audit,
            "4": self.search_vulnerabilities,
            "5": self.network_analysis,
            "6": self.nmap_scan,
            "7": self.web_fuzzing,
            "8": self.crypto_analysis,
            "9": self.ctf_helper,
            "10": self.bug_bounty_helper,
            "11": self.web_security_testing,
            "12": self.sql_injection_test,
            "13": self.malware_analysis,
            "14": self.ioc_extraction,
            "15": self.attack_pattern_id,
            "16": self.threat_intelligence,
            "17": self.view_vulnerabilities,
            "18": self.view_ctf_solutions,
            "19": self.view_bug_bounty,
            "20": self.clear_memory,
            "21": self.check_tools,
            "22": self.direct_query,
            "23": self.save_session,
            "24": self.exit_app,
        }
        
        if choice in routes:
            print(f"\n{Colors.BOLD}{'='*60}{Colors.ENDC}")
            routes[choice]()
            print(f"{Colors.BOLD}{'='*60}{Colors.ENDC}\n")
        else:
            print(f"{Colors.FAIL}[!] Invalid choice{Colors.ENDC}")
    
    def analyze_vulnerability(self):
        """Analyze a vulnerability"""
        print(f"\n{Colors.OKCYAN}[*] VULNERABILITY ANALYSIS{Colors.ENDC}")
        
        description = input(f"{Colors.OKGREEN}Describe the vulnerability:{Colors.ENDC} ")
        severity = input(f"{Colors.OKGREEN}Severity (low/medium/high/critical):{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Analyzing...{Colors.ENDC}")
        response = self.ai.analyze_vulnerability(description, severity)
        
        print(f"\n{Colors.OKGREEN}[+] Analysis:{Colors.ENDC}")
        print(response)
        
        # Store in memory
        save = input(f"\n{Colors.OKGREEN}Save to memory? (y/n):{Colors.ENDC} ")
        if save.lower() == 'y':
            self.memory.store_vulnerability(
                vuln_type="manual_analysis",
                pattern=description,
                severity=severity,
                context={"analysis": response}
            )
            print(f"{Colors.OKGREEN}[+] Stored in memory{Colors.ENDC}")
    
    def build_exploit_chain(self):
        """Build exploit chain"""
        print(f"\n{Colors.OKCYAN}[*] EXPLOIT CHAIN BUILDER{Colors.ENDC}")
        
        initial_vuln = input(f"{Colors.OKGREEN}Initial vulnerability type:{Colors.ENDC} ")
        target = input(f"{Colors.OKGREEN}Target description:{Colors.ENDC} ")
        
        chain = self.exploit_builder.build_chain(initial_vuln, target)
        
        print(f"\n{Colors.OKGREEN}[+] Exploit Chain:{Colors.ENDC}")
        print(json.dumps(chain, indent=2))
        
        # Analyze feasibility
        target_info = {
            "waf": input(f"{Colors.OKGREEN}WAF present? (y/n):{Colors.ENDC} ").lower() == 'y',
            "https": input(f"{Colors.OKGREEN}HTTPS enabled? (y/n):{Colors.ENDC} ").lower() == 'y',
            "csp": input(f"{Colors.OKGREEN}CSP enabled? (y/n):{Colors.ENDC} ").lower() == 'y',
        }
        
        feasibility = self.exploit_builder.analyze_chain_feasibility(chain, target_info)
        print(f"\n{Colors.OKGREEN}[+] Feasibility Analysis:{Colors.ENDC}")
        print(json.dumps(feasibility, indent=2, default=str))
    
    def code_audit(self):
        """Audit code for security issues"""
        print(f"\n{Colors.OKCYAN}[*] CODE SECURITY AUDIT{Colors.ENDC}")
        
        code_file = input(f"{Colors.OKGREEN}Enter code file path:{Colors.ENDC} ")
        
        if not Path(code_file).exists():
            print(f"{Colors.FAIL}[!] File not found{Colors.ENDC}")
            return
        
        with open(code_file, 'r') as f:
            code = f.read()
        
        print(f"{Colors.WARNING}[*] Analyzing code...{Colors.ENDC}")
        
        # Vulnerability detection
        findings = self.vuln_detector.detect_in_code(code)
        
        # Crypto analysis
        crypto_issues = self.crypto_analyzer.check_implementation(code)
        
        print(f"\n{Colors.OKGREEN}[+] Vulnerabilities Found: {len(findings)}{Colors.ENDC}")
        for finding in findings:
            severity_color = Colors.FAIL if finding['severity'] == 'critical' else Colors.WARNING
            print(f"\n{severity_color}{finding['type']} (Line {finding['line']}){Colors.ENDC}")
            print(f"  Pattern: {finding['pattern']}")
            print(f"  CWE: {finding['cwe']}")
        
        print(f"\n{Colors.OKGREEN}[+] Cryptographic Issues: {len(crypto_issues)}{Colors.ENDC}")
        for issue in crypto_issues:
            print(f"\n{Colors.WARNING}{issue['message']}{Colors.ENDC}")
            print(f"  Type: {issue['type']}")
    
    def search_vulnerabilities(self):
        """Search vulnerability patterns"""
        print(f"\n{Colors.OKCYAN}[*] VULNERABILITY PATTERN SEARCH{Colors.ENDC}")
        
        query = input(f"{Colors.OKGREEN}Enter vulnerability type or keyword:{Colors.ENDC} ")
        
        similar = self.memory.find_similar_vulnerabilities(query)
        
        print(f"\n{Colors.OKGREEN}[+] Found {len(similar)} similar vulnerabilities:{Colors.ENDC}")
        for vuln in similar:
            print(f"\n  Type: {vuln['type']}")
            print(f"  Pattern: {vuln['pattern']}")
            print(f"  Severity: {vuln['severity']}")
            print(f"  Similarity: {vuln['similarity']:.2%}")
    
    def network_analysis(self):
        """Analyze network security"""
        print(f"\n{Colors.OKCYAN}[*] NETWORK SECURITY ANALYSIS{Colors.ENDC}")
        
        scan_result = input(f"{Colors.OKGREEN}Paste network scan results (or 'file:path'):{Colors.ENDC} ")
        
        if scan_result.startswith('file:'):
            file_path = scan_result[5:].strip()
            with open(file_path, 'r') as f:
                scan_result = f.read()
        
        print(f"{Colors.WARNING}[*] Analyzing network...{Colors.ENDC}")
        response = self.ai.network_analysis(scan_result)
        
        print(f"\n{Colors.OKGREEN}[+] Analysis:{Colors.ENDC}")
        print(response)
    
    def nmap_scan(self):
        """Run nmap scan"""
        print(f"\n{Colors.OKCYAN}[*] NETWORK SCAN (NMAP){Colors.ENDC}")
        
        if not self.toolkit.installed_tools.get('nmap'):
            print(f"{Colors.FAIL}[!] Nmap not installed{Colors.ENDC}")
            return
        
        target = input(f"{Colors.OKGREEN}Target (IP/hostname):{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Scanning {target}...{Colors.ENDC}")
        result = self.toolkit.scan_network(target)
        
        if "error" in result:
            print(f"{Colors.FAIL}[!] Error: {result['error']}{Colors.ENDC}")
        else:
            print(f"\n{Colors.OKGREEN}[+] Scan Results:{Colors.ENDC}")
            print(result['output'][:1000])
            
            # Analyze with AI
            print(f"\n{Colors.WARNING}[*] Analyzing results...{Colors.ENDC}")
            analysis = self.ai.network_analysis(result['output'])
            print(f"\n{Colors.OKGREEN}[+] AI Analysis:{Colors.ENDC}")
            print(analysis[:500])
    
    def web_fuzzing(self):
        """Web fuzzing with ffuf"""
        print(f"\n{Colors.OKCYAN}[*] WEB FUZZING (FFUF){Colors.ENDC}")
        
        if not self.toolkit.installed_tools.get('ffuf'):
            print(f"{Colors.FAIL}[!] ffuf not installed{Colors.ENDC}")
            print(f"{Colors.OKGREEN}Install with: go install github.com/ffuf/ffuf@latest{Colors.ENDC}")
            return
        
        url = input(f"{Colors.OKGREEN}Target URL (use FUZZ placeholder):{Colors.ENDC} ")
        wordlist = input(f"{Colors.OKGREEN}Wordlist path (default: /usr/share/wordlists/dirb/common.txt):{Colors.ENDC} ")
        
        if not wordlist:
            wordlist = "/usr/share/wordlists/dirb/common.txt"
        
        print(f"{Colors.WARNING}[*] Fuzzing {url}...{Colors.ENDC}")
        result = self.toolkit.web_fuzzing(url, wordlist)
        
        print(f"\n{Colors.OKGREEN}[+] Results:{Colors.ENDC}")
        print(result.get('output', result.get('error', 'No output')))
    
    def crypto_analysis(self):
        """Analyze cryptography"""
        print(f"\n{Colors.OKCYAN}[*] CRYPTOGRAPHIC ANALYSIS{Colors.ENDC}")
        
        algorithm = input(f"{Colors.OKGREEN}Algorithm (MD5/SHA1/DES/AES/etc):{Colors.ENDC} ")
        
        analysis = self.crypto_analyzer.analyze_algorithm(algorithm)
        
        print(f"\n{Colors.OKGREEN}[+] Algorithm: {analysis['algorithm']}{Colors.ENDC}")
        print(f"  Secure: {Colors.OKGREEN if analysis['secure'] else Colors.FAIL}{analysis['secure']}{Colors.ENDC}")
        
        if analysis['issues']:
            print(f"\n{Colors.FAIL}[!] Issues:{Colors.ENDC}")
            for issue in analysis['issues']:
                print(f"    - [{issue['severity']}] {issue['description']}")
        
        if analysis['recommendations']:
            print(f"\n{Colors.OKGREEN}[+] Recommendations:{Colors.ENDC}")
            for rec in analysis['recommendations']:
                print(f"    - {rec}")
    
    def ctf_helper(self):
        """Help with CTF challenges"""
        print(f"\n{Colors.OKCYAN}[*] CTF CHALLENGE HELPER{Colors.ENDC}")
        
        challenge = input(f"{Colors.OKGREEN}Challenge name:{Colors.ENDC} ")
        category = input(f"{Colors.OKGREEN}Category (crypto/pwn/web/rev/misc):{Colors.ENDC} ")
        stuck_at = input(f"{Colors.OKGREEN}What are you stuck at?{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Generating hints...{Colors.ENDC}")
        response = self.ai.ctf_hint(challenge, category, stuck_at)
        
        print(f"\n{Colors.OKGREEN}[+] Hints & Techniques:{Colors.ENDC}")
        print(response)
        
        save = input(f"\n{Colors.OKGREEN}Save solution? (y/n):{Colors.ENDC} ")
        if save.lower() == 'y':
            solution = input(f"{Colors.OKGREEN}Enter your solution:{Colors.ENDC} ")
            techniques = input(f"{Colors.OKGREEN}Techniques used (comma-separated):{Colors.ENDC} ").split(',')
            self.memory.store_ctf_solution(challenge, category, solution, techniques)
            print(f"{Colors.OKGREEN}[+] Stored in memory{Colors.ENDC}")
    
    def bug_bounty_helper(self):
        """Bug bounty hunting assistance"""
        print(f"\n{Colors.OKCYAN}[*] BUG BOUNTY ASSISTANT{Colors.ENDC}")
        
        target = input(f"{Colors.OKGREEN}Target domain/application:{Colors.ENDC} ")
        scope = input(f"{Colors.OKGREEN}Scope of testing:{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Generating testing plan...{Colors.ENDC}")
        response = self.ai.bug_bounty_assistant(target, scope)
        
        print(f"\n{Colors.OKGREEN}[+] Recommended Testing Plan:{Colors.ENDC}")
        print(response)
    
    def web_security_testing(self):
        """Web security testing guidance"""
        print(f"\n{Colors.OKCYAN}[*] WEB SECURITY TESTING{Colors.ENDC}")
        
        url = input(f"{Colors.OKGREEN}Target URL:{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Generating testing checklist...{Colors.ENDC}")
        response = self.ai.query_with_context(
            f"Create a comprehensive web security testing checklist for {url}. Include OWASP Top 10, API security, and common vulnerabilities.",
            "bug_bounty"
        )
        
        print(f"\n{Colors.OKGREEN}[+] Testing Checklist:{Colors.ENDC}")
        print(response)
    
    def sql_injection_test(self):
        """SQL injection testing"""
        print(f"\n{Colors.OKCYAN}[*] SQL INJECTION TESTING{Colors.ENDC}")
        
        if not self.toolkit.installed_tools.get('sqlmap'):
            print(f"{Colors.FAIL}[!] sqlmap not installed{Colors.ENDC}")
            print(f"{Colors.OKGREEN}Install with: pip install sqlmap{Colors.ENDC}")
            return
        
        url = input(f"{Colors.OKGREEN}Target URL with parameter (e.g., ?id=1):{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Testing for SQL injection...{Colors.ENDC}")
        result = self.toolkit.test_sql_injection(url)
        
        print(f"\n{Colors.OKGREEN}[+] Results:{Colors.ENDC}")
        print(result.get('output', result.get('error', 'No output')))
    
    def malware_analysis(self):
        """Malware behavior analysis"""
        print(f"\n{Colors.OKCYAN}[*] MALWARE BEHAVIOR ANALYSIS{Colors.ENDC}")
        
        behavior = input(f"{Colors.OKGREEN}Describe malware behavior:{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Analyzing...{Colors.ENDC}")
        response = self.ai.malware_analyst(behavior)
        
        print(f"\n{Colors.OKGREEN}[+] Analysis:{Colors.ENDC}")
        print(response)
    
    def ioc_extraction(self):
        """Extract and analyze IOCs"""
        print(f"\n{Colors.OKCYAN}[*] IOC EXTRACTION & ANALYSIS{Colors.ENDC}")
        
        text = input(f"{Colors.OKGREEN}Paste threat intelligence text (or 'file:path'):{Colors.ENDC} ")
        
        if text.startswith('file:'):
            file_path = text[5:].strip()
            with open(file_path, 'r') as f:
                text = f.read()
        
        iocs = self.malware_analyzer.extract_iocs(text)
        
        print(f"\n{Colors.OKGREEN}[+] Extracted IOCs:{Colors.ENDC}")
        for ioc_type, values in iocs.items():
            print(f"\n  {ioc_type.upper()}:")
            for value in values[:10]:
                print(f"    - {value}")
    
    def attack_pattern_id(self):
        """Identify attack patterns"""
        print(f"\n{Colors.OKCYAN}[*] ATTACK PATTERN IDENTIFICATION{Colors.ENDC}")
        
        print(f"{Colors.OKGREEN}Enter indicators (one per line, empty line to finish):{Colors.ENDC}")
        indicators = []
        while True:
            indicator = input()
            if not indicator:
                break
            indicators.append(indicator)
        
        if not indicators:
            print(f"{Colors.FAIL}[!] No indicators provided{Colors.ENDC}")
            return
        
        pattern = self.pattern_engine.identify_attack_pattern(indicators)
        
        print(f"\n{Colors.OKGREEN}[+] Identified Attack Pattern:{Colors.ENDC}")
        print(f"  Phase: {pattern['phase']}")
        print(f"  Techniques: {', '.join(pattern['techniques'])}")
        print(f"  Confidence: {pattern['confidence']:.2%}")
    
    def threat_intelligence(self):
        """Threat intelligence query"""
        print(f"\n{Colors.OKCYAN}[*] THREAT INTELLIGENCE{Colors.ENDC}")
        
        query = input(f"{Colors.OKGREEN}What threat do you want to research?:{Colors.ENDC} ")
        
        print(f"{Colors.WARNING}[*] Researching...{Colors.ENDC}")
        response = self.ai.query_with_context(
            f"Research and provide threat intelligence on: {query}",
            "general"
        )
        
        print(f"\n{Colors.OKGREEN}[+] Threat Intelligence:{Colors.ENDC}")
        print(response)
    
    def view_vulnerabilities(self):
        """View learned vulnerabilities"""
        print(f"\n{Colors.OKCYAN}[*] LEARNED VULNERABILITIES{Colors.ENDC}")
        
        data = self.memory._load_json(self.memory.vulnerability_patterns)
        vulns = data.get('patterns', [])
        
        print(f"\n{Colors.OKGREEN}[+] Total learned: {len(vulns)}{Colors.ENDC}")
        for vuln in vulns[-10:]:
            print(f"\n  Type: {vuln['type']}")
            print(f"  Pattern: {vuln['pattern']}")
            print(f"  Severity: {vuln['severity']}")
    
    def view_ctf_solutions(self):
        """View CTF solutions"""
        print(f"\n{Colors.OKCYAN}[*] CTF SOLUTIONS{Colors.ENDC}")
        
        data = self.memory._load_json(self.memory.ctf_solutions)
        solutions = data.get('solutions', [])
        
        print(f"\n{Colors.OKGREEN}[+] Total solutions: {len(solutions)}{Colors.ENDC}")
        for sol in solutions[-10:]:
            print(f"\n  Challenge: {sol['name']} ({sol['category']})")
            print(f"  Techniques: {', '.join(sol['techniques'])}")
    
    def view_bug_bounty(self):
        """View bug bounty findings"""
        print(f"\n{Colors.OKCYAN}[*] BUG BOUNTY FINDINGS{Colors.ENDC}")
        
        data = self.memory._load_json(self.memory.bug_bounty_findings)
        findings = data.get('findings', [])
        
        patterns = self.memory.get_bug_bounty_patterns()
        
        print(f"\n{Colors.OKGREEN}[+] Total findings: {len(findings)}{Colors.ENDC}")
        print(f"\n{Colors.OKGREEN}Vulnerability distribution:{Colors.ENDC}")
        for vuln_type, count in patterns.items():
            print(f"  {vuln_type}: {count}")
    
    def clear_memory(self):
        """Clear memory databases"""
        confirm = input(f"{Colors.FAIL}[!] Are you sure? This will delete all learned data (y/n):{Colors.ENDC} ")
        if confirm.lower() == 'y':
            import shutil
            shutil.rmtree(self.memory.memory_dir)
            self.memory = SecurityMemoryBank()
            print(f"{Colors.OKGREEN}[+] Memory cleared{Colors.ENDC}")
    
    def check_tools(self):
        """Check installed security tools"""
        print(f"\n{Colors.OKCYAN}[*] INSTALLED SECURITY TOOLS{Colors.ENDC}")
        print()
        
        for tool, installed in sorted(self.toolkit.installed_tools.items()):
            status = f"{Colors.OKGREEN}✓{Colors.ENDC}" if installed else f"{Colors.FAIL}✗{Colors.ENDC}"
            print(f"  {status} {tool}")
    
    def direct_query(self):
        """Direct query to AI"""
        print(f"\n{Colors.OKCYAN}[*] DIRECT AI QUERY{Colors.ENDC}")
        
        query = input(f"{Colors.OKGREEN}Your question:{Colors.ENDC} ")
        context = input(f"{Colors.OKGREEN}Context type (general/vulnerability/exploit/ctf/bug_bounty):{Colors.ENDC} ") or "general"
        
        print(f"\n{Colors.WARNING}[*] Querying AI...{Colors.ENDC}")
        response = self.ai.query_with_context(query, context)
        
        print(f"\n{Colors.OKGREEN}[+] Response:{Colors.ENDC}")
        print(response)
    
    def save_session(self):
        """Save session to file"""
        print(f"\n{Colors.OKCYAN}[*] SAVE SESSION{Colors.ENDC}")
        
        session_name = input(f"{Colors.OKGREEN}Session name:{Colors.ENDC} ")
        session_file = Path(f"sessions/{session_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        session_file.parent.mkdir(exist_ok=True)
        
        session_data = {
            "timestamp": datetime.now().isoformat(),
            "memory_dir": str(self.memory.memory_dir)
        }
        
        with open(session_file, 'w') as f:
            json.dump(session_data, f, indent=2)
        
        print(f"{Colors.OKGREEN}[+] Session saved to {session_file}{Colors.ENDC}")
    
    def exit_app(self):
        """Exit application"""
        print(f"\n{Colors.OKGREEN}[+] Goodbye!{Colors.ENDC}")
        self.running = False


def main():
    """Main entry point"""
    try:
        cli = SecurityAssistantCLI()
        cli.run()
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}[!] Interrupted{Colors.ENDC}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.FAIL}[!] Fatal error: {str(e)}{Colors.ENDC}")
        sys.exit(1)


if __name__ == "__main__":
    main()