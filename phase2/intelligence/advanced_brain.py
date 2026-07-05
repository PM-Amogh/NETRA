"""
Advanced Research-Grade AI Brain for Cybersecurity
Phase 2: Intelligence Enhancement Layer
Built for security engineers, architects, and security researchers writing papers
"""

import json
import numpy as np
from typing import Dict, List, Tuple, Any, Optional
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
import hashlib
import requests
from collections import defaultdict
import re
from abc import ABC, abstractmethod


@dataclass
class ResearchContext:
    """Research-grade context for analysis"""
    topic: str
    domain: str
    depth: str  # shallow, medium, deep, expert
    format: str  # summary, detailed, research_paper, technical_spec
    citations: bool = True
    include_code: bool = True
    include_proofs: bool = True
    timestamp: str = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now().isoformat()


@dataclass
class VulnerabilityProfile:
    """Advanced vulnerability profile for research"""
    cve_id: str
    name: str
    description: str
    severity: str
    cvss_score: float
    affected_versions: List[str]
    attack_vector: str
    attack_complexity: str
    privileges_required: str
    user_interaction: str
    scope: str
    confidentiality: str
    integrity: str
    availability: str
    exploit_availability: str
    exploit_maturity: str
    related_cves: List[str]
    published_date: str
    updated_date: str
    discovered_by: str
    known_exploits: List[str]
    mitigation_strategies: List[str]
    research_papers: List[str]
    proof_of_concept: Optional[str] = None
    
    def to_dict(self):
        return asdict(self)


class VectorDatabase:
    """Semantic vector database for similarity-based search"""
    
    def __init__(self, dimension=384, storage_path="./phase2/vector_storage"):
        self.dimension = dimension
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.vectors = {}  # id -> vector
        self.metadata = {}  # id -> metadata
        self.index_file = self.storage_path / "vector_index.json"
        self.embeddings_file = self.storage_path / "embeddings.npy"
        
        self._load_database()
    
    def _load_database(self):
        """Load existing database"""
        if self.index_file.exists():
            with open(self.index_file, 'r') as f:
                self.metadata = json.load(f)
        
        if self.embeddings_file.exists():
            # Load vectors (in real implementation, use np.load)
            pass
    
    def add_vulnerability(self, vuln_id: str, description: str, metadata: Dict):
        """Add vulnerability to vector database"""
        # Create embedding (using simple hash-based approach for demo)
        embedding = self._create_embedding(description)
        
        self.vectors[vuln_id] = embedding
        self.metadata[vuln_id] = {
            "type": "vulnerability",
            "description": description,
            "metadata": metadata,
            "timestamp": datetime.now().isoformat()
        }
        
        self._save_database()
    
    def find_similar(self, query: str, top_k: int = 5, threshold: float = 0.7) -> List[Tuple[str, float]]:
        """Find similar vulnerabilities using vector similarity"""
        query_embedding = self._create_embedding(query)
        
        similarities = []
        for vuln_id, vector in self.vectors.items():
            similarity = self._cosine_similarity(query_embedding, vector)
            if similarity >= threshold:
                similarities.append((vuln_id, similarity))
        
        return sorted(similarities, key=lambda x: x[1], reverse=True)[:top_k]
    
    def _create_embedding(self, text: str) -> np.ndarray:
        """Create text embedding (simplified for demo)"""
        # In production, use sentence-transformers
        words = text.lower().split()
        embedding = np.zeros(self.dimension)
        
        for i, word in enumerate(words[:self.dimension]):
            hash_val = int(hashlib.md5(word.encode()).hexdigest(), 16)
            embedding[i] = hash_val % 256
        
        # Normalize
        norm = np.linalg.norm(embedding)
        if norm > 0:
            embedding = embedding / norm
        
        return embedding
    
    def _cosine_similarity(self, a: np.ndarray, b: np.ndarray) -> float:
        """Calculate cosine similarity between vectors"""
        dot_product = np.dot(a, b)
        norm_a = np.linalg.norm(a)
        norm_b = np.linalg.norm(b)
        
        if norm_a == 0 or norm_b == 0:
            return 0.0
        
        return dot_product / (norm_a * norm_b)
    
    def _save_database(self):
        """Save database to disk"""
        with open(self.index_file, 'w') as f:
            json.dump(self.metadata, f, indent=2)
    
    def get_statistics(self) -> Dict:
        """Get database statistics"""
        return {
            "total_vectors": len(self.vectors),
            "dimension": self.dimension,
            "types": self._count_by_type(),
            "size_mb": self._calculate_size(),
        }
    
    def _count_by_type(self) -> Dict[str, int]:
        """Count items by type"""
        counts = defaultdict(int)
        for meta in self.metadata.values():
            counts[meta.get("type", "unknown")] += 1
        return dict(counts)
    
    def _calculate_size(self) -> float:
        """Calculate database size in MB"""
        size = 0
        if self.index_file.exists():
            size += self.index_file.stat().st_size
        if self.embeddings_file.exists():
            size += self.embeddings_file.stat().st_size
        return size / (1024 * 1024)


class ThreatIntelligenceEngine:
    """Real-time threat intelligence with CVE tracking"""
    
    def __init__(self, storage_path="./phase2/advanced_memory"):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.cve_database = self.storage_path / "cve_database.json"
        self.threat_intel = self.storage_path / "threat_intelligence.json"
        
        self.cves = self._load_cves()
        self.threats = self._load_threats()
    
    def _load_cves(self) -> Dict:
        """Load CVE database"""
        if self.cve_database.exists():
            with open(self.cve_database, 'r') as f:
                return json.load(f)
        return {}
    
    def _load_threats(self) -> Dict:
        """Load threat intelligence"""
        if self.threat_intel.exists():
            with open(self.threat_intel, 'r') as f:
                return json.load(f)
        return {"threats": [], "trends": [], "statistics": {}}
    
    def analyze_vulnerability_impact(self, cve_id: str) -> Dict:
        """Analyze impact of a vulnerability"""
        if cve_id not in self.cves:
            return {"status": "not_found"}
        
        cve = self.cves[cve_id]
        
        return {
            "cve_id": cve_id,
            "name": cve.get("name"),
            "severity": cve.get("severity"),
            "cvss_score": cve.get("cvss_score"),
            "affected_products": len(cve.get("affected_versions", [])),
            "exploits_available": len(cve.get("known_exploits", [])),
            "active_exploitation": cve.get("active_exploitation", False),
            "threat_actors": cve.get("threat_actors", []),
            "recommendations": self._generate_recommendations(cve),
            "urgency_score": self._calculate_urgency(cve)
        }
    
    def _generate_recommendations(self, cve: Dict) -> List[str]:
        """Generate recommendations for a CVE"""
        recommendations = []
        
        severity = cve.get("severity", "").lower()
        if severity in ["critical", "high"]:
            recommendations.append("Apply security patch immediately")
        
        if cve.get("active_exploitation"):
            recommendations.append("This vulnerability is actively exploited in the wild")
        
        if cve.get("known_exploits"):
            recommendations.append(f"Exploit code available - {len(cve['known_exploits'])} variants")
        
        if cve.get("workaround"):
            recommendations.append(f"Temporary workaround available: {cve['workaround']}")
        
        return recommendations
    
    def _calculate_urgency(self, cve: Dict) -> float:
        """Calculate urgency score (0-10)"""
        urgency = 0.0
        
        # CVSS score (0-10)
        cvss = float(cve.get("cvss_score", 0))
        urgency += cvss
        
        # Active exploitation (extra 2 points)
        if cve.get("active_exploitation"):
            urgency += 2
        
        # Public exploit available (extra 1.5 points)
        if cve.get("known_exploits"):
            urgency += 1.5
        
        # Threat actor interest (extra 1 point)
        if cve.get("threat_actors"):
            urgency += 1
        
        return min(urgency, 10.0)
    
    def get_trending_threats(self, days: int = 7) -> List[Dict]:
        """Get trending threats"""
        # Implementation would fetch from threat feeds
        return self.threats.get("trends", [])
    
    def predict_vulnerability(self, product: str, version: str) -> Dict:
        """Predict if product is likely vulnerable"""
        return {
            "product": product,
            "version": version,
            "high_risk_cves": [],
            "medium_risk_cves": [],
            "recommendation": "Perform vulnerability assessment"
        }
    
    def track_threat_actor(self, actor_name: str) -> Dict:
        """Track specific threat actor"""
        threats = self.threats.get("threats", [])
        actor_threats = [t for t in threats if actor_name.lower() in str(t).lower()]
        
        return {
            "actor": actor_name,
            "known_campaigns": len(actor_threats),
            "recent_activity": actor_threats[:5] if actor_threats else [],
            "target_sectors": self._extract_sectors(actor_threats),
            "tools_used": self._extract_tools(actor_threats)
        }
    
    def _extract_sectors(self, threats: List) -> List[str]:
        """Extract target sectors"""
        # Implementation
        return []
    
    def _extract_tools(self, threats: List) -> List[str]:
        """Extract tools used by actor"""
        # Implementation
        return []
    
    def _save_database(self):
        """Save to disk"""
        with open(self.cve_database, 'w') as f:
            json.dump(self.cves, f, indent=2)
        with open(self.threat_intel, 'w') as f:
            json.dump(self.threats, f, indent=2)


class AdvancedBrain:
    """Research-grade AI brain integrating all Phase 2 components"""
    
    def __init__(self, ollama_url="http://localhost:11434"):
        self.ollama_url = ollama_url
        self.vector_db = VectorDatabase()
        self.threat_intel = ThreatIntelligenceEngine()
        
        # Research contexts
        self.research_papers = {}
        self.generated_code = {}
        self.self_improvement_log = []
    
    def research_vulnerability(self, cve_id: str, context: ResearchContext = None) -> Dict:
        """
        Research a vulnerability in depth with research-grade output
        """
        if context is None:
            context = ResearchContext(
                topic=cve_id,
                domain="vulnerability_research",
                depth="deep"
            )
        
        # Get threat intelligence
        threat_data = self.threat_intel.analyze_vulnerability_impact(cve_id)
        
        # Find similar vulnerabilities from vector database
        similar = self.vector_db.find_similar(cve_id)
        
        # Generate research prompt
        research_prompt = self._build_research_prompt(cve_id, threat_data, context)
        
        # Query advanced brain
        analysis = self._query_research_brain(research_prompt, context)
        
        return {
            "cve_id": cve_id,
            "threat_analysis": threat_data,
            "similar_vulnerabilities": similar,
            "research_analysis": analysis,
            "research_depth": context.depth,
            "timestamp": datetime.now().isoformat()
        }
    
    def _build_research_prompt(self, cve_id: str, threat_data: Dict, context: ResearchContext) -> str:
        """Build advanced research prompt"""
        
        prompt = f"""You are a world-class cybersecurity researcher writing for the top security conferences.

Research Task: {context.topic}
Domain: {context.domain}
Depth Level: {context.depth}
Output Format: {context.format}

Context:
- Threat Data: {json.dumps(threat_data, indent=2)}
- Research Focus: {context.domain}

Requirements:
- Be technically precise and academically rigorous
- Include methodology and reasoning
- Provide citations where applicable
- Include proof-of-concept if relevant
- Suggest future research directions
- {f'Generate research paper' if context.format == 'research_paper' else 'Provide detailed analysis'}

Please provide comprehensive analysis:"""
        
        return prompt
    
    def _query_research_brain(self, prompt: str, context: ResearchContext) -> str:
        """Query the advanced brain with research context"""
        try:
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": "mistral",
                    "prompt": prompt,
                    "stream": False,
                    "temperature": 0.6,  # More focused for research
                    "top_k": 40,
                    "top_p": 0.9
                },
                timeout=180  # Longer timeout for research
            )
            
            if response.status_code == 200:
                return response.json()['response']
            return f"Error: {response.status_code}"
        
        except Exception as e:
            return f"Error querying brain: {str(e)}"
    
    def generate_exploit(self, vulnerability_type: str, target: str) -> Dict:
        """Generate exploit code for a vulnerability"""
        
        prompt = f"""Generate a professional exploit for {vulnerability_type} in {target}.

Requirements:
1. Working proof-of-concept code
2. Clear explanations of each step
3. Error handling
4. Comments in code
5. Testing methodology
6. Disclaimer about responsible use

Provide the complete exploit code with documentation."""
        
        exploit_code = self._query_research_brain(prompt, ResearchContext(
            topic=f"Exploit: {vulnerability_type}",
            domain="exploit_development",
            depth="expert",
            format="technical_spec"
        ))
        
        # Store generated code
        code_id = hashlib.md5(exploit_code.encode()).hexdigest()[:8]
        self.generated_code[code_id] = {
            "type": vulnerability_type,
            "target": target,
            "code": exploit_code,
            "timestamp": datetime.now().isoformat()
        }
        
        return {
            "code_id": code_id,
            "exploit": exploit_code,
            "type": vulnerability_type
        }
    
    def generate_research_paper(self, topic: str, research_data: Dict) -> str:
        """Generate academic-style research paper"""
        
        paper_prompt = f"""Write a comprehensive academic research paper on: {topic}

Paper Structure:
1. Abstract (150-200 words)
2. Introduction (2-3 paragraphs)
3. Literature Review
4. Methodology
5. Findings and Analysis
6. Implications
7. Future Research Directions
8. Conclusions
9. References

Research Data:
{json.dumps(research_data, indent=2)}

Format: Academic paper suitable for publication in top-tier security conferences.
Include proper citations and references."""
        
        paper = self._query_research_brain(paper_prompt, ResearchContext(
            topic=topic,
            domain="academic_research",
            depth="expert",
            format="research_paper",
            citations=True
        ))
        
        # Store paper
        paper_id = hashlib.md5(topic.encode()).hexdigest()[:8]
        self.research_papers[paper_id] = {
            "topic": topic,
            "content": paper,
            "timestamp": datetime.now().isoformat()
        }
        
        return paper
    
    def self_audit_code(self, code: str, filename: str = "unknown") -> Dict:
        """Self-audit own code for improvements"""
        
        audit_prompt = f"""Analyze this Python code for:
1. Security issues
2. Performance bottlenecks
3. Code quality improvements
4. Best practices violations
5. Potential bugs
6. Optimization opportunities

File: {filename}

Code:
```python
{code[:2000]}
```

Provide:
- List of issues found
- Severity level for each
- Specific recommendations
- Example fixes for top 3 issues"""
        
        audit_result = self._query_research_brain(audit_prompt, ResearchContext(
            topic="Code Self-Audit",
            domain="code_quality",
            depth="expert",
            format="detailed"
        ))
        
        return {
            "filename": filename,
            "audit_result": audit_result,
            "timestamp": datetime.now().isoformat()
        }
    
    def suggest_improvements(self) -> List[Dict]:
        """Suggest system improvements"""
        
        improvement_prompt = """Analyze the cybersecurity AI system and suggest improvements:
1. Performance optimizations
2. New features to add
3. Code refactoring needs
4. Security hardening
5. Usability improvements
6. Integration opportunities

Prioritize by impact and effort."""
        
        suggestions = self._query_research_brain(improvement_prompt, ResearchContext(
            topic="System Improvement Analysis",
            domain="system_engineering",
            depth="expert",
            format="detailed"
        ))
        
        # Log suggestion
        self.self_improvement_log.append({
            "timestamp": datetime.now().isoformat(),
            "suggestions": suggestions
        })
        
        return [{
            "suggestion": suggestions,
            "timestamp": datetime.now().isoformat()
        }]
    
    def get_brain_statistics(self) -> Dict:
        """Get brain statistics"""
        return {
            "vector_database": self.vector_db.get_statistics(),
            "research_papers_generated": len(self.research_papers),
            "code_snippets_generated": len(self.generated_code),
            "self_improvement_logs": len(self.self_improvement_log),
            "timestamp": datetime.now().isoformat()
        }


# Example usage
if __name__ == "__main__":
    brain = AdvancedBrain()
    
    # Example 1: Research a vulnerability
    context = ResearchContext(
        topic="CVE-2024-1234",
        domain="vulnerability_research",
        depth="expert",
        format="research_paper"
    )
    
    # Example 2: Generate exploit
    exploit = brain.generate_exploit("SQL Injection", "Web Application")
    print(f"Generated exploit ID: {exploit['code_id']}")
    
    # Example 3: Get brain statistics
    stats = brain.get_brain_statistics()
    print(f"Brain statistics: {json.dumps(stats, indent=2)}")