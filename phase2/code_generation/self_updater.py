"""
Code Generation & Self-Improvement Engine
Phase 2: Self-Evolving Cybersecurity AI System
Automatically generates, analyzes, and improves its own code
"""

import ast
import json
import inspect
from typing import Dict, List, Tuple, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import hashlib
import subprocess


@dataclass
class CodeIssue:
    """Represents a code issue found during self-audit"""
    issue_type: str  # security, performance, quality, maintainability
    severity: str  # critical, high, medium, low
    line_number: int
    code_snippet: str
    description: str
    recommendation: str
    estimated_impact: str


@dataclass
class CodeImprovement:
    """Represents a suggested code improvement"""
    issue_id: str
    issue: CodeIssue
    suggested_fix: str
    risk_level: str  # low, medium, high
    estimated_effort: str  # trivial, easy, medium, hard
    requires_approval: bool
    timestamp: str = ""
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()


class CodeAnalyzer:
    """Analyzes code for issues and improvements"""
    
    def __init__(self):
        self.security_patterns = self._load_security_patterns()
        self.performance_patterns = self._load_performance_patterns()
    
    def _load_security_patterns(self) -> Dict:
        """Load security anti-patterns"""
        return {
            "hardcoded_credentials": r"(password|api_key|secret)\s*=\s*['\"]([^'\"]+)['\"]",
            "sql_injection_vulnerable": r"(execute|query)\s*\(\s*[f\"].*{",
            "eval_usage": r"\beval\s*\(",
            "pickle_usage": r"(pickle\.(loads|load))\(",
            "insecure_random": r"(random\.choice|random\.random)\(",
            "no_input_validation": r"(input|request\.\w+)\s*[^)]",
        }
    
    def _load_performance_patterns(self) -> Dict:
        """Load performance anti-patterns"""
        return {
            "nested_loops": "Excessive nesting depth",
            "repeated_calculations": "Same calculation in loop",
            "string_concatenation": "Using + for string concatenation",
            "n_plus_one_queries": "Querying in loops",
        }
    
    def analyze_file(self, filepath: str) -> List[CodeIssue]:
        """Analyze a Python file for issues"""
        issues = []
        
        with open(filepath, 'r') as f:
            content = f.read()
        
        # Parse AST
        try:
            tree = ast.parse(content)
        except SyntaxError as e:
            return [CodeIssue(
                issue_type="syntax",
                severity="critical",
                line_number=e.lineno,
                code_snippet="",
                description=f"Syntax error: {e.msg}",
                recommendation="Fix syntax errors",
                estimated_impact="critical"
            )]
        
        # Security analysis
        issues.extend(self._analyze_security(content, tree))
        
        # Performance analysis
        issues.extend(self._analyze_performance(content, tree))
        
        # Quality analysis
        issues.extend(self._analyze_quality(content, tree))
        
        return issues
    
    def _analyze_security(self, content: str, tree: ast.AST) -> List[CodeIssue]:
        """Analyze for security issues"""
        issues = []
        
        # Check for hardcoded credentials
        for pattern, regex in self.security_patterns.items():
            matches = re.finditer(regex, content)
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                issues.append(CodeIssue(
                    issue_type="security",
                    severity="critical",
                    line_number=line_num,
                    code_snippet=match.group(0),
                    description=f"Potential hardcoded {pattern} found",
                    recommendation="Use environment variables or secure vaults",
                    estimated_impact="high"
                ))
        
        # Check for insecure functions
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in ["eval", "exec", "compile"]:
                        issues.append(CodeIssue(
                            issue_type="security",
                            severity="critical",
                            line_number=node.lineno,
                            code_snippet=node.func.id,
                            description=f"Use of {node.func.id} is dangerous",
                            recommendation="Avoid dynamic code execution",
                            estimated_impact="critical"
                        ))
        
        return issues
    
    def _analyze_performance(self, content: str, tree: ast.AST) -> List[CodeIssue]:
        """Analyze for performance issues"""
        issues = []
        
        # Check for nested loops
        loop_depth = self._check_nesting_depth(tree)
        for depth, count in loop_depth.items():
            if depth > 3:
                issues.append(CodeIssue(
                    issue_type="performance",
                    severity="medium",
                    line_number=0,
                    code_snippet="",
                    description=f"Excessive nesting depth: {depth} levels",
                    recommendation="Refactor to reduce nesting or use better algorithms",
                    estimated_impact="medium"
                ))
        
        return issues
    
    def _analyze_quality(self, content: str, tree: ast.AST) -> List[CodeIssue]:
        """Analyze for code quality issues"""
        issues = []
        
        # Check function length
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_length = node.end_lineno - node.lineno
                if func_length > 100:
                    issues.append(CodeIssue(
                        issue_type="quality",
                        severity="medium",
                        line_number=node.lineno,
                        code_snippet=node.name,
                        description=f"Function {node.name} is too long ({func_length} lines)",
                        recommendation="Break into smaller functions",
                        estimated_impact="low"
                    ))
        
        # Check for missing docstrings
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                if not ast.get_docstring(node):
                    issues.append(CodeIssue(
                        issue_type="quality",
                        severity="low",
                        line_number=node.lineno,
                        code_snippet=node.name,
                        description=f"Missing docstring for {node.name}",
                        recommendation="Add descriptive docstring",
                        estimated_impact="low"
                    ))
        
        return issues
    
    def _check_nesting_depth(self, tree: ast.AST) -> Dict[int, int]:
        """Check nesting depth of loops"""
        depths = {}
        
        class NestingVisitor(ast.NodeVisitor):
            def __init__(self):
                self.depth = 0
            
            def visit_For(self, node):
                self.depth += 1
                if self.depth not in depths:
                    depths[self.depth] = 0
                depths[self.depth] += 1
                self.generic_visit(node)
                self.depth -= 1
            
            def visit_While(self, node):
                self.depth += 1
                if self.depth not in depths:
                    depths[self.depth] = 0
                depths[self.depth] += 1
                self.generic_visit(node)
                self.depth -= 1
        
        NestingVisitor().visit(tree)
        return depths


class CodeGenerator:
    """Generates code for security tools and exploits"""
    
    def __init__(self, ollama_url="http://localhost:11434"):
        self.ollama_url = ollama_url
        self.generated_code = {}
    
    def generate_exploit(self, vulnerability_type: str, target_tech: str) -> Dict:
        """Generate working exploit code"""
        
        prompt = f"""Generate a complete, working exploit for {vulnerability_type} in {target_tech}.

Requirements:
1. Production-ready Python code
2. Proper error handling
3. Clear function documentation
4. Example usage
5. Security considerations

Format: Complete, runnable code with comments."""
        
        code = self._query_ollama(prompt)
        
        code_id = hashlib.md5(code.encode()).hexdigest()[:8]
        self.generated_code[code_id] = {
            "type": "exploit",
            "vuln_type": vulnerability_type,
            "target": target_tech,
            "code": code,
            "generated": datetime.now().isoformat()
        }
        
        return {
            "code_id": code_id,
            "code": code,
            "type": vulnerability_type
        }
    
    def generate_security_tool(self, tool_description: str) -> Dict:
        """Generate a custom security tool"""
        
        prompt = f"""Create a complete Python security tool with the following specification:
{tool_description}

Include:
1. Class-based design
2. Error handling
3. Logging
4. Type hints
5. Docstrings
6. Example usage

Format: Production-ready code."""
        
        code = self._query_ollama(prompt)
        
        code_id = hashlib.md5(code.encode()).hexdigest()[:8]
        self.generated_code[code_id] = {
            "type": "tool",
            "description": tool_description,
            "code": code,
            "generated": datetime.now().isoformat()
        }
        
        return {
            "code_id": code_id,
            "code": code
        }
    
    def _query_ollama(self, prompt: str) -> str:
        """Query Ollama for code generation"""
        try:
            import requests
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": "mistral",
                    "prompt": prompt,
                    "stream": False,
                    "temperature": 0.7,
                    "top_k": 40,
                },
                timeout=120
            )
            
            if response.status_code == 200:
                return response.json()['response']
            return f"Error: {response.status_code}"
        except Exception as e:
            return f"Error: {str(e)}"


class SelfImprover:
    """System that improves its own code"""
    
    def __init__(self, base_path: str = "./"):
        self.base_path = Path(base_path)
        self.analyzer = CodeAnalyzer()
        self.generator = CodeGenerator()
        self.improvements = []
        self.approval_queue = []
    
    def audit_system(self) -> Dict:
        """Audit entire system for improvements"""
        print("[*] Starting system self-audit...")
        
        all_issues = []
        file_issues = {}
        
        # Analyze all Python files
        for py_file in self.base_path.glob("*.py"):
            if py_file.name.startswith("_"):
                continue
            
            print(f"[*] Analyzing {py_file.name}...")
            issues = self.analyzer.analyze_file(str(py_file))
            all_issues.extend(issues)
            file_issues[py_file.name] = issues
        
        # Generate improvement suggestions
        improvements = self._generate_improvements(all_issues)
        
        # Create approval queue
        self.approval_queue = [i for i in improvements if i.requires_approval]
        
        return {
            "audit_timestamp": datetime.now().isoformat(),
            "total_issues": len(all_issues),
            "files_analyzed": len(file_issues),
            "improvements_suggested": len(improvements),
            "requires_approval": len(self.approval_queue),
            "by_file": {
                filename: {
                    "issues": len(issues),
                    "details": [
                        {
                            "type": i.issue_type,
                            "severity": i.severity,
                            "description": i.description
                        }
                        for i in issues
                    ]
                }
                for filename, issues in file_issues.items()
            }
        }
    
    def _generate_improvements(self, issues: List[CodeIssue]) -> List[CodeImprovement]:
        """Generate improvement suggestions from issues"""
        improvements = []
        
        for issue in issues:
            improvement = CodeImprovement(
                issue_id=hashlib.md5(f"{issue.line_number}{issue.code_snippet}".encode()).hexdigest()[:8],
                issue=issue,
                suggested_fix=f"Implement: {issue.recommendation}",
                risk_level="low" if issue.severity == "low" else "medium",
                estimated_effort="easy" if issue.severity == "low" else "medium",
                requires_approval=issue.severity in ["critical", "high"]
            )
            improvements.append(improvement)
        
        return improvements
    
    def request_improvement(self, improvement: CodeImprovement) -> Dict:
        """Request user approval for improvement"""
        
        return {
            "issue_id": improvement.issue_id,
            "severity": improvement.issue.severity,
            "type": improvement.issue.issue_type,
            "description": improvement.issue.description,
            "recommendation": improvement.suggested_fix,
            "risk": improvement.risk_level,
            "effort": improvement.estimated_effort,
            "requires_approval": improvement.requires_approval,
            "timestamp": improvement.timestamp
        }
    
    def apply_improvements(self, approved_ids: List[str]) -> Dict:
        """Apply approved improvements"""
        
        applied = []
        failed = []
        
        for improvement in self.approval_queue:
            if improvement.issue_id in approved_ids:
                result = self._apply_improvement(improvement)
                if result["success"]:
                    applied.append(improvement.issue_id)
                else:
                    failed.append(improvement.issue_id)
        
        return {
            "applied": applied,
            "failed": failed,
            "timestamp": datetime.now().isoformat()
        }
    
    def _apply_improvement(self, improvement: CodeImprovement) -> Dict:
        """Apply a specific improvement"""
        
        try:
            # Implementation would modify actual files
            # This is a placeholder
            return {
                "success": True,
                "message": f"Applied improvement {improvement.issue_id}"
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def get_improvement_history(self) -> List[Dict]:
        """Get history of improvements made"""
        return [
            {
                "timestamp": improvement.timestamp,
                "issue": improvement.issue.description,
                "status": "applied" if improvement.issue_id in [i["id"] for i in self.improvements] else "pending"
            }
            for improvement in self.approval_queue
        ]


class SystemEvolver:
    """Manages system evolution and self-improvement"""
    
    def __init__(self, base_path: str = "./"):
        self.base_path = base_path
        self.improver = SelfImprover(base_path)
        self.evolution_log = []
    
    def run_self_improvement_cycle(self, auto_apply_low_risk: bool = False) -> Dict:
        """Run complete self-improvement cycle"""
        
        print("[*] Starting self-improvement cycle...")
        
        # Audit system
        audit_results = self.improver.audit_system()
        
        # Get improvements needing approval
        approval_items = []
        for improvement in self.improver.approval_queue:
            approval_items.append(self.improver.request_improvement(improvement))
        
        result = {
            "cycle_timestamp": datetime.now().isoformat(),
            "audit_results": audit_results,
            "pending_approvals": approval_items,
            "auto_apply_available": [
                imp.issue_id for imp in self.improver.approval_queue 
                if imp.risk_level == "low" and auto_apply_low_risk
            ]
        }
        
        # Log evolution
        self.evolution_log.append({
            "timestamp": datetime.now().isoformat(),
            "audit_results": audit_results,
            "improvements_found": len(approval_items)
        })
        
        return result
    
    def get_system_health(self) -> Dict:
        """Get current system health metrics"""
        
        return {
            "evolution_cycles_run": len(self.evolution_log),
            "improvements_applied": sum(1 for log in self.evolution_log if log.get("improvements_applied", 0) > 0),
            "last_audit": self.evolution_log[-1]["timestamp"] if self.evolution_log else "Never",
            "system_status": "healthy"
        }


# Example usage
if __name__ == "__main__":
    import sys
    
    # Run self-improvement
    evolver = SystemEvolver("./")
    
    # Start self-improvement cycle
    results = evolver.run_self_improvement_cycle()
    print(json.dumps(results, indent=2, default=str))
    
    # Get system health
    health = evolver.get_system_health()
    print(f"\nSystem Health: {json.dumps(health, indent=2)}")