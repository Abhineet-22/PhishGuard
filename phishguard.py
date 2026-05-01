#!/usr/bin/env python3

import sys
import os
import argparse
import email
from email import policy
from email.parser import BytesParser
import re
import hashlib
import json
import time

# Importing standard libraries - requests, dnspython
try:
    import requests
    import dns.resolver
except ImportError:
    print("\033[91m[!] Missing dependencies. Run: sudo apt install python3-requests python3-dnspython\033[0m")
    sys.exit(1)

# ANSI Color codes
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# --- CONFIGURATION ---
VT_API_KEY = os.environ.get('VT_API_KEY')
# AI: Always use local Ollama (llama3) on the Ubuntu VM
USE_OLLAMA = True
OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3" # Can be changed to 'mistral', 'gemma', etc. based on what has been installed
OLLAMA_TIMEOUT = int(os.environ.get('OLLAMA_TIMEOUT', '60'))

# --- PATTERN DATABASE ---
THREAT_PATTERNS = {
    "Urgency & Pressure": [
        r"immediate action required", r"account.*suspended", r"unauthorized access",
        r"verify.*identity", r"permanently delete", r"security notice",
        r"expiring soon", r"act now", r"24 hours to respond", r"final warning",
        r"account termination", r"suspicious activity detected", r"login attempt"
    ],
    "Financial & Tax": [
        r"irs.*refund", r"unpaid invoice", r"payment declined", r"wire transfer",
        r"bank details", r"tax notification", r"overdue payment", r"direct deposit",
        r"payment confirmation", r"ach transaction", r"billing error", r"refund processed"
    ],
    "Credential Harvesting": [
        r"validate your account", r"update your password", r"confirm your email",
        r"click here to login", r"sign in to view", r"reset password",
        r"secure center", r"verify your device", r"reactivate.*account"
    ],
    "CEO Fraud / BEC (Business Email Compromise)": [
        r"are you in the office", r"confidential request", r"urgent wire",
        r"change of banking details", r"process this payment", r"secret project",
        r"gift card", r"itunes card", r"google play card", r"send me your phone number",
        r"lawyer.*waiting", r"acquisition.*deal"
    ],
    "Tech Support Scams": [
        r"virus detected", r"windows defender alert", r"zeus virus",
        r"call this number", r"toll-free", r"microsoft.*support", r"geek squad",
        r"subscription renewed", r"auto-renewal", r"cancel your subscription"
    ],
    "Delivery & Logistics": [
        r"package.*pending", r"delivery.*failed", r"unclaimed parcel",
        r"shipping fee", r"tracking number", r"schedule.*delivery",
        r"incorrect address", r"warehouse.*hold"
    ],
    "Legal & Regulatory Threats": [
        r"dmca copyright infringement", r"cease and desist", r"legal action",
        r"court notice", r"subpoena", r"jury duty", r"warrant issued",
        r"gdpr violation", r"statutory damages", r"section 504", r"lawsuit"
    ],
    "Sextortion & Blackmail": [
        r"recorded you", r"webcam", r"pornographic", r"dirty little secret",
        r"trojan", r"keylogger", r"pay in bitcoin", r"publish.*video",
        r"contact list", r"social media friends"
    ],
    "Crypto Scams": [
        r"bitcoin", r"btc wallet", r"ethereum", r"crypto payment",
        r"blockchain transfer", r"investment opportunity", r"200% returns",
        r"connect.*wallet", r"airdrop"
    ],
    "Employment Scams": [
        r"job offer", r"work from home", r"part-time", r"weekly pay",
        r"no interview", r"start immediately", r"check processing",
        r"buy equipment", r"secret shopper"
    ],
    "Romance Scams": [
        r"travel money", r"stuck at customs", r"hospital bill",
        r"cannot meet", r"trust me", r"my love", r"widowed"
    ],
    "Technical Obfuscation": [
        # Zero-width characters used to bypass spam filters
        r"\u200b", r"\u200c", r"\u200d", r"\uFEFF",
        # Base64 strings
        r"[A-Za-z0-9+/]{50,}={0,2}",
        # Hidden HTML/Scripting artifacts
        r"display:\s*none", r"visibility:\s*hidden", r"document\.write"
    ]
}

class PhishAnalyzer:
    def __init__(self, file_path, use_ai=False):
        self.file_path = file_path
        self.use_ai = use_ai
        self.score = 0
        self.findings = []
        self.headers = {}
        self.body_content = ""
        self.attachments = []
        self.msg = None

    def load_email(self):
        if not os.path.exists(self.file_path):
            print(f"{Colors.FAIL}[!] Error: File not found.{Colors.ENDC}")
            sys.exit(1)
        
        with open(self.file_path, 'rb') as fp:
            self.msg = BytesParser(policy=policy.default).parse(fp)

    def analyze_headers(self):
        self.headers['From'] = str(self.msg.get('From'))
        self.headers['Reply-To'] = str(self.msg.get('Reply-To'))
        self.headers['Subject'] = str(self.msg.get('Subject'))

        # Extract email address
        from_match = re.search(r'<(.+?)>', self.headers['From'])
        from_addr = from_match.group(1) if from_match else self.headers['From']
        
        # 1. Reply-To Mismatch
        if 'None' not in self.headers['Reply-To']:
            if from_addr not in self.headers['Reply-To']:
                self.score += 20
                self.findings.append(f"{Colors.WARNING}[Header] 'Reply-To' mismatch detected.{Colors.ENDC}")

        # 2. DNS Check
        try:
            domain = from_addr.split('@')[1]
            try:
                dns.resolver.resolve(domain, 'MX')
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                self.score += 40
                self.findings.append(f"{Colors.FAIL}[DNS] Sender domain '{domain}' has NO valid MX records.{Colors.ENDC}")
        except:
            pass 

    def analyze_body_keywords(self):
        # Extract body
        if self.msg.is_multipart():
            for part in self.msg.walk():
                if part.get_content_type() == "text/plain":
                    try: self.body_content += part.get_content()
                    except: pass
        else:
            try: self.body_content = self.msg.get_content()
            except: pass

        # Huge List Scan
        for category, patterns in THREAT_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, self.body_content, re.IGNORECASE):
                    self.score += 10
                    self.findings.append(f"{Colors.WARNING}[Keyword] {category} trigger: '{pattern}'{Colors.ENDC}")

        # URL Check — include leetcoded and defanged forms like 'hxxp', 'http[:]//', or 'example[.]com'
        urls = re.findall(r'(?i)(?:https?://|hxxps?://|hxxp\[:\]//|http\[:\]//|https?\[:\]//)?(?:[A-Za-z0-9\-]+(?:(?:\.|\[\.\]|\(\.\)|&#46;|\s+dot\s+)[A-Za-z0-9\-]+)+(?:/[^\s]*)?)', self.body_content)
        for url in urls:
            if re.search(r"://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
                self.score += 25
                self.findings.append(f"{Colors.FAIL}[Link] Raw IP URL detected: {url}{Colors.ENDC}")

    def query_llm(self):
        """Sends the email body to a local LLM (Ollama) for a second opinion."""
        if not self.body_content:
            return

        print(f"{Colors.OKCYAN}[*] Sending content to Neural Engine...{Colors.ENDC}")

        prompt = f"""
        Act as a cybersecurity expert. Analyze the following email text for phishing indicators.
        Be concise. Output only a short JSON object with keys: "is_phishing" (boolean), "confidence" (0-100), and "reason" (short string).

        Email Subject: {self.headers.get('Subject')}
        Email Body:
        {self.body_content[:1000]}
        """

        try:
            payload = {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "format": "json"}
            try:
                response = requests.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT)
            except requests.exceptions.ReadTimeout:
                msg = f"[AI] Ollama at {OLLAMA_URL} timed out after {OLLAMA_TIMEOUT}s."
                self.findings.append(f"{Colors.WARNING}{msg} Skipping AI analysis.{Colors.ENDC}")
                return
            except requests.exceptions.RequestException as e:
                self.findings.append(f"{Colors.WARNING}[AI] Ollama request failed: {e}{Colors.ENDC}")
                return

            try:
                resp_json = response.json()
            except ValueError:
                self.findings.append(f"{Colors.WARNING}[AI] Ollama returned non-JSON response (status {response.status_code}): {response.text}{Colors.ENDC}")
                return

            if isinstance(resp_json, dict) and 'response' in resp_json:
                result = resp_json.get('response', '{}')
            elif isinstance(resp_json, str):
                result = resp_json
            else:
                result = json.dumps(resp_json)

            # Parse AI Response
            try:
                ai_data = json.loads(result)
                if ai_data.get('is_phishing'):
                    self.score += int(ai_data.get('confidence', 0) * 0.5)
                    self.findings.append(f"{Colors.FAIL}[AI Analysis] {ai_data.get('reason')}{Colors.ENDC}")
                else:
                    self.findings.append(f"{Colors.OKGREEN}[AI Analysis] AI believes this is safe.{Colors.ENDC}")
            except Exception:
                self.findings.append(f"{Colors.WARNING}[AI] Raw Output: {result.strip()}{Colors.ENDC}")

        except Exception as e:
            self.findings.append(f"{Colors.WARNING}[AI] Analysis failed: {e}{Colors.ENDC}")

    def generate_report(self):
        print(f"\n{Colors.BOLD}--- PHISHGUARD ULTIMATE REPORT ---{Colors.ENDC}")
        print(f"{Colors.OKBLUE}Analyzed:{Colors.ENDC} {self.file_path}")
        print(f"From: {self.headers.get('From')}")
        
        if self.findings:
            print(f"\n{Colors.BOLD}[Detected Threats]{Colors.ENDC}")
            for finding in self.findings:
                print(f" - {finding}")
        
        print(f"\n{Colors.BOLD}--- VERDICT ---{Colors.ENDC}")
        if(self.score >= 100):
            print(f"Threat Score: Maximum (100+)")
        else:
            print(f"Threat Score: {self.score}/100")
        
        if self.score >= 50:
            print(f"{Colors.FAIL}{Colors.BOLD}DANGEROUS / PHISHING{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}{Colors.BOLD}PHISHING/LEGITIMATE{Colors.ENDC}")
        print("-" * 40 + "\n")

def main():
    parser = argparse.ArgumentParser(description="PhishGuard Ultimate")
    parser.add_argument("file", help="Path to .eml file")
    parser.add_argument("--ai", action="store_true", help="Enable AI Analysis (Requires local Ollama/llama3)")
    args = parser.parse_args()

    analyzer = PhishAnalyzer(args.file, args.ai)
    analyzer.load_email()
    analyzer.analyze_headers()
    analyzer.analyze_body_keywords()
    
    if args.ai:
        analyzer.query_llm()
        
    analyzer.generate_report()

if __name__ == "__main__":
    main()