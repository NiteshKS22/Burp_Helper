# AI Pentester Pro v1.7.15
### *The Autonomous AI-Driven Security Combat Suite for Burp Suite*

**AI Pentester Pro** is a high-fidelity, autonomous security extension designed to transform Burp Suite into an AI-powered Security Operations Center. It merges traditional intercepting proxy capabilities with advanced large language models (LLMs) to automate vulnerability discovery, WAF bypass synthesis, and exploit development.

## 🖼️ Visual Insights

![Dashboard Overview](images/Screenshot%202026-05-13%20135622.png)
*Sovereign Command Dashboard (V2.0) with real-time telemetry pulse and Chronos event feed.*

<p align="center">
  <img src="images/Screenshot%202026-05-13%20135756.png" width="45%" alt="Mapper Intelligence" />
  <img src="images/Screenshot%202026-05-13%20135919.png" width="45%" alt="WAF Bypass Architect" />
</p>
<p align="center">
  <em>Left: Interactive Mapper Canvas | Right: WAF Bypass Architect and Synthesis Engine</em>
</p>

![AI Analyzer & Config](images/Screenshot%202026-05-13%20140720.png)
*Deep-context vulnerability analysis and system configuration.*

---

## ⚡ Sovereign Command Dashboard (V2.0)
The heart of the suite. A real-time tactical overview providing millisecond-accurate telemetry.
- **Chronos Event Feed**: A live, scrolling timeline of every WAF block and security alert detected across the Burp ecosystem.
- **Mission KPIs**: Visual cards tracking Endpoint Discovery, WAF Penetration, and Critical Anomalies.
- **Telemetry Pulse**: A custom Graphics2D real-time graph visualizing attack surface expansion and defensive response intensity.
- **Action Core**: One-click kill-switches and rapid-navigation shortcuts for mission-critical control.

## 🛡️ WAF Bypass Architect
An elite evasion engine that turns defensive blocks into offensive opportunities.
- **Autonomous Fingerprinting**: Instantly identifies the target WAF (Cloudflare, Akamai, AWS, Barracuda, etc.).
- **Triple-Action Synthesis**: Orchestrates a workflow of Technical Fuzzing, Surface Analysis, and AI-driven payload generation.
- **Shadow Sentinel**: Background interception that auto-captures 403s/406s for immediate bypass research.

## 🔮 Core Tactical Modules

| Module | Description |
| :--- | :--- |
| **AI Analyzer** | Deep-context scanning of HTTP requests using customizable security templates. |
| **Repeater-AI** | An inline specialist that assists you directly during manual repeater exploration. |
| **Spotlight** | A passive background monitor that flags traffic anomalies and sensitive data leaks in real-time. |
| **Mapper** | A visual, interactive graph of your target's attack surface with critical path discovery. |
| **Sequencer-AI** | Analyzes multi-step application flows for complex business logic vulnerabilities. |
| **Exploit Builder** | Generates weaponized exploit scripts (Python, Go, JS) directly from vulnerable requests. |
| **Time-Machine** | An autonomous mission replayer that can re-test entire attack chains with modified variables. |

---

## 🚀 Installation & Setup

### Prerequisites
1. **Burp Suite Professional or Community**.
2. **Jython 2.7.x** standalone JAR (Configure in Burp > Extender > Options).
3. **API Access**: An API key for one of the supported providers (Groq, Gemini, or a local Ollama instance).

### Loading the Extension
1. Go to the **Extensions** tab in Burp.
2. Click **Add**.
3. Select **Extension Type: Python**.
4. Select `burp_helper.py` as the extension file.
5. Click **Next** and wait for the "Sovereign Command Center" to initialize.

---

## ⚙️ Configuration
Navigate to the **Config** tab within the extension to:
- Select your **AI Provider** (Groq is recommended for speed, Gemini for large context).
- Input your **API Key**.
- Choose the **Model** (e.g., `llama-3.1-70b`, `gemini-1.5-pro`).
- Configure **Proxy Interception** and **Response Truncation** settings.

---

## 📄 Autonomous Reporting
The **Report Generator** automatically harvests data from all active modules (Mapper, Spotlight, WAF Sentinel) to build a professional, CISO-grade security assessment. It includes:
- **AI Executive Summary**: A 2-paragraph high-level risk overview authored by the AI.
- **Severity Distribution**: Metric breakdown of all identified risks.
- **Technical Detail**: Categorized findings with original request/response telemetry.

---

## ⚠️ Disclaimer
*This tool is designed for authorized penetration testing and security research purposes only. The authors are not responsible for any unauthorized use or damage caused by this software. Always ensure you have explicit permission before testing any target.*

---
**Developed with ❤️ by [Nitesh Kumar](https://github.com/nitshkumar)**
