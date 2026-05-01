# PhishGuard

**PhishGuard** is a powerful Linux command-line utility designed to analyze `.eml` files for phishing indicators. It combines traditional heuristic pattern matching, DNS validation, and optional AI-driven analysis using a local Large Language Model (Ollama).

---

## 🚀 Features

*   **Header Analysis:** Detects `Reply-To` mismatches and spoofing attempts.
*   **DNS Validation:** Checks if the sender's domain has valid MX (Mail Exchange) records.
*   **Heuristic Engine:** Scans for over 10 categories of threat patterns, including:
    *   Urgency & Pressure
    *   CEO Fraud / Business Email Compromise (BEC)
    *   Credential Harvesting
    *   Sextortion & Blackmail
    *   Technical Obfuscation (Zero-width characters, Base64, etc.)
*   **URL Inspection:** Identifies raw IP-based URLs and defanged links (e.g., `hxxp`, `[.]`).
*   **AI Neural Engine:** Optional integration with **Ollama (llama3)** for contextual "second opinion" analysis.
*   **Colorful CLI Reporting:** Clear, easy-to-read terminal output with a calculated threat score.

---

## 🛠️ Installation

### 1. Prerequisites
Ensure you are running a Linux environment with Python 3 installed.

### 2. Install Python Dependencies
PhishGuard requires `requests` and `dnspython`. Install them via `apt`:

```bash
sudo apt update
sudo apt install python3-requests python3-dnspython
```

### 3. (Optional) Setup AI Analysis
To use the `--ai` flag, you must have [Ollama](https://ollama.com/) installed and running locally with the `llama3` model.

```bash
# Start Ollama service (if not running)
ollama serve

# Pull the required model
ollama pull llama3
```

---

## 📖 Usage

Make the script executable:
```bash
chmod +x PhishGuard.py
```

### Basic Analysis
Run a standard heuristic and DNS scan on an email file:
```bash
python3 PhishGuard.py suspect_email.eml
```

### Advanced AI Analysis
Enable the neural engine for a more nuanced analysis of the email body:
```bash
python3 PhishGuard.py suspect_email.eml --ai
```

---

## 📊 Threat Scoring
The utility assigns a score based on findings:
*   **< 50:** Likely Legitimate / Low Risk.
*   **50 - 99:** Suspicious / Potential Phish.
*   **100+:** High Risk / Confirmed Phishing.

---

## ⚙️ Configuration
You can customize the AI behavior using Environment Variables:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `OLLAMA_TIMEOUT` | Seconds to wait for AI response | `60` |
| `VT_API_KEY` | Placeholder for future VirusTotal integration | `None` |

---

## 🛡️ Security Disclaimer
PhishGuard is an analysis tool. Always handle suspicious `.eml` files in a partitioned or sandboxed environment. Do not click links or open attachments found within the analyzed emails.
