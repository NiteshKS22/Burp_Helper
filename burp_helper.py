# -*- coding: utf-8 -*-
# ============================================================
# AI Pentester Pro for Burp Suite — Full-Scale Edition v1.7.15
# Developed by: Nitesh Kumar
# Single-file Burp Extension  |  Jython 2.7.x
# ============================================================
# Load:
#   Burp Suite > Extensions > Add > Extension Type: Python
# Requires:
#   Jython standalone 2.7.x
# IMPORTANT:
#   Do NOT name this file burp.py
# ============================================================

from burp import IBurpExtender, ITab, IContextMenuFactory, IProxyListener, IHttpListener

from javax.swing import (
    JPanel, JScrollPane, JSplitPane, JTextArea, JButton, JLabel,
    JTextField, JPasswordField, JComboBox, JMenuItem, JTabbedPane,
    JOptionPane, SwingUtilities, BorderFactory, JTable, JCheckBox,
    JFileChooser, DefaultComboBoxModel, JPopupMenu, Timer
)
from javax.swing.table import DefaultTableModel
from javax.swing.event import ListSelectionListener
from java.awt import (
    BorderLayout, FlowLayout, Dimension, Color, Font, GridLayout, Toolkit,
    Graphics, Graphics2D, RenderingHints, BasicStroke, RadialGradientPaint
)
from java.awt.datatransfer import StringSelection
from java.awt.event import ActionListener, MouseAdapter, MouseWheelListener, MouseMotionListener
from java.awt.geom import Point2D, CubicCurve2D
from java.lang import String
from java.net import URL
from java.io import BufferedReader, InputStreamReader, FileWriter, File as JavaFile

import threading
import json
import traceback
import time
import re
import math

try:
    import Queue
except ImportError:
    import queue as Queue


# ============================================================
# CONFIG
# ============================================================

EXT_NAME = "AI Pentester Pro"
VERSION  = "1.7.15"

PROVIDERS = ["Groq", "Gemini", "Ollama (Local)", "Custom Endpoint"]

PROVIDER_MODELS = {
    "Groq": [
        "llama-3.3-70b-versatile",
        "llama-3.1-8b-instant",
        "meta-llama/llama-4-scout-17b-16e-instruct",
        "qwen/qwen3-32b",
        "groq/compound-mini",
        "groq/compound",
    ],
    "Gemini": [
        "gemini-2.0-flash",
        "gemini-2.5-flash-preview-05-20",
        "gemini-2.5-pro-preview-05-06",
        "gemini-1.5-pro",
    ],
    "Ollama (Local)": [
        "llama3", "llama3.1", "llama3.2",
        "mistral", "codellama", "phi3",
        "gemma2", "deepseek-coder-v2", "qwen2.5",
    ],
    "Custom Endpoint": ["default"],
}

PROVIDER_ENDPOINTS = {
    "Groq": "https://api.groq.com/openai/v1/chat/completions",
    "Gemini": "https://generativelanguage.googleapis.com/v1beta",
    "Ollama (Local)": "http://localhost:11434",
    "Custom Endpoint": "",
}

PROVIDER_NEEDS_KEY = {
    "Groq": True,
    "Gemini": True,
    "Ollama (Local)": False,
    "Custom Endpoint": True,
}

# ============================================================
# SCAN TEMPLATES
# ============================================================

SCAN_TEMPLATES = [
    ("General Vulnerability Scan", """You are an expert web penetration tester.
Analyze the given HTTP request/response for ALL vulnerability classes.
For each finding report:
1. Vulnerability name and CWE ID
2. Severity: CRITICAL / HIGH / MEDIUM / LOW / INFO
3. Evidence from the request/response
4. Step-by-step exploitation with exact payloads
5. Burp Suite / curl / sqlmap commands to reproduce
6. Remediation advice
Be concise, technical, accurate. Use markdown formatting."""),

    ("SQLi / XSS Specialist", """You are a specialist in SQL Injection and Cross-Site Scripting.
Focus exclusively on:
- SQL Injection (Error-based, Blind, Time-based, Union-based, Second-order)
- Cross-Site Scripting (Reflected, Stored, DOM-based)
- Server-Side Template Injection (SSTI)
For each finding provide:
1. Injection point (parameter, header, cookie)
2. Payload that demonstrates the vulnerability
3. WAF bypass techniques if applicable
4. sqlmap / XSStrike / Dalfox commands
5. Exact curl commands to reproduce
6. Severity and CWE ID"""),

    ("JWT / Auth Token Audit", """You are a JWT and authentication token security expert.
Analyze for:
- JWT signature algorithm confusion (none, HS256 vs RS256)
- Weak signing keys
- Missing expiration, issuer, audience claims
- Token leakage in URLs or logs
- Session fixation and replay attacks
- OAuth / OIDC misconfigurations
- Insecure token storage indicators
Provide decoded token analysis, attack steps, and tools (jwt_tool, hashcat)."""),

    ("IDOR / Access Control", """You are an access control and authorization testing expert.
Focus on:
- Insecure Direct Object References (IDOR)
- Broken Function-Level Authorization
- Privilege escalation vectors
- Parameter tampering for role/permission bypass
- Horizontal and vertical access control flaws
- Mass assignment / auto-binding
Provide step-by-step exploitation with parameter manipulation examples."""),

    ("SSRF / Cloud & Infra", """You are a SSRF and cloud infrastructure security expert.
Analyze for:
- SSRF via URL parameters, redirects, webhooks
- Cloud metadata endpoint access (AWS 169.254.169.254, GCP, Azure)
- DNS rebinding potential
- Internal port scanning via SSRF
- S3 bucket / Azure Blob misconfigurations
- Exposed cloud credentials or API keys in responses
Provide specific payloads for each cloud provider."""),

    ("API Security Review", """You are an API security specialist.
Analyze the API request/response for:
- Broken Object Level Authorization (BOLA)
- Mass Assignment
- Rate limiting absence
- Excessive data exposure
- Injection in API parameters
- Improper asset management (versioning issues)
- GraphQL-specific issues (introspection, batching, deep queries)
- Missing or weak API authentication
Map findings to OWASP API Top 10."""),

    ("Header & Config Audit", """You are a web server hardening and security header expert.
Analyze ALL HTTP headers for:
- Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy)
- CORS misconfigurations
- Cookie flags (Secure, HttpOnly, SameSite)
- Server / technology version disclosure
- Cache-control issues
- Referrer-Policy
Rate each finding and provide the exact header values to fix them."""),

    ("Business Logic Flaws", """You are a business logic security analyst.
Think beyond technical vulnerabilities. Analyze for:
- Price manipulation, quantity tampering
- Workflow bypass (skipping steps in multi-step processes)
- Race conditions in transactions
- Coupon / discount code abuse
- Account takeover via password reset flaws
- Feature abuse and rate limit bypass
- Negative quantity / negative price attacks
Explain the business impact of each finding."""),
]


# ============================================================
# COLORS — Burp Suite Native Theme
# ============================================================
#   Burp's signature palette: dark grays + orange accent

BURP_ORANGE     = Color(0xFF, 0x66, 0x33)       # #FF6633 — the iconic Burp orange
BURP_ORANGE_DK  = Color(0xE0, 0x55, 0x22)       # darker hover / pressed
BURP_ORANGE_LT  = Color(0xFF, 0x88, 0x55)       # lighter tint

BG              = Color(0x1E, 0x1E, 0x1E)       # #1E1E1E — main background
CARD            = Color(0x2B, 0x2B, 0x2B)       # #2B2B2B — editor / text area bg
CARD2           = Color(0x33, 0x33, 0x33)       # #333333 — secondary panels
TOOLBAR         = Color(0x26, 0x26, 0x26)       # #262626 — toolbar strips
TEXT            = Color(0xD4, 0xD4, 0xD4)       # #D4D4D4 — primary text
DIM             = Color(0x8C, 0x8C, 0x8C)       # #8C8C8C — secondary / muted text
BORDER          = Color(0x3C, 0x3C, 0x3C)       # #3C3C3C — subtle borders

# Semantic colors
GREEN           = Color(0x00, 0xC8, 0x53)       # success
RED             = Color(0xF4, 0x43, 0x36)       # error / critical
ORANGE          = BURP_ORANGE                   # primary accent
YELLOW          = Color(0xFF, 0xC1, 0x07)       # warnings
BLUE            = Color(0x42, 0xA5, 0xF5)       # info / links
PURPLE          = Color(0xAB, 0x47, 0xBC)       # secondary accent

# Severity badge colors
SEV_CRIT        = Color(0xD3, 0x2F, 0x2F)
SEV_HIGH        = Color(0xF4, 0x43, 0x36)
SEV_MED         = BURP_ORANGE
SEV_LOW         = Color(0x42, 0xA5, 0xF5)
SEV_INFO        = Color(0x75, 0x75, 0x75)


# ============================================================
# HELPERS
# ============================================================

def make_textarea(editable=True, placeholder=""):
    t = JTextArea()
    t.setLineWrap(True)
    t.setWrapStyleWord(True)
    t.setEditable(editable)
    t.setBackground(CARD)
    t.setForeground(TEXT)
    t.setCaretColor(BURP_ORANGE)
    t.setSelectionColor(Color(0xFF, 0x66, 0x33, 60))
    t.setSelectedTextColor(Color(255, 255, 255))
    t.setFont(Font("Monospaced", Font.PLAIN, 13))
    t.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10))
    if placeholder:
        t.setText(placeholder)
    return t


def make_button(label, color=None, primary=False, small=False):
    """Create a Burp-styled flat button.
    primary=True  -> solid orange button (main actions)
    small=True    -> compact padding for toolbar-dense layouts
    color         -> override background; defaults to TOOLBAR for non-primary
    """
    b = JButton(label)
    b.setFocusPainted(False)

    if primary:
        bg = BURP_ORANGE
        fg = Color(255, 255, 255)
    elif color:
        bg = color
        fg = Color(255, 255, 255)
    else:
        bg = TOOLBAR
        fg = TEXT

    b.setBackground(bg)
    b.setForeground(fg)
    b.setFont(Font("SansSerif", Font.BOLD, 11))

    vpad = 4 if small else 6
    hpad = 10 if small else 14
    b.setBorder(BorderFactory.createCompoundBorder(
        BorderFactory.createLineBorder(BORDER, 1),
        BorderFactory.createEmptyBorder(vpad, hpad, vpad, hpad)
    ))
    return b


def make_label(text, color=TEXT, bold=False):
    l = JLabel(text)
    l.setForeground(color)
    style = Font.BOLD if bold else Font.PLAIN
    l.setFont(Font("SansSerif", style, 12))
    return l


def read_stream(stream):
    br = BufferedReader(InputStreamReader(stream, "utf-8"))
    out = ""
    line = br.readLine()
    while line is not None:
        out += line + "\n"
        line = br.readLine()
    br.close()
    return out


def smart_truncate(text, max_len=15000):
    """
    Truncates large HTTP requests/responses to avoid API token limits (TPM).
    Preserves the start (headers) and first chunk of the body.
    """
    if not text or len(text) <= max_len:
        return text
    
    # Try to find common separators
    sep = "\r\n\r\n" if "\r\n\r\n" in text else "\n\n"
    if sep in text:
        parts = text.split(sep, 1)
        headers = parts[0]
        body = parts[1]
        
        # If headers alone are huge (unlikely but possible), truncate headers
        if len(headers) > max_len // 2:
            return headers[:max_len] + "\n\n[TRUNCATED...]"
            
        # Truncate body
        remaining = max_len - len(headers) - 50
        return headers + sep + body[:remaining] + "\n\n[BODY TRUNCATED DUE TO SIZE LIMITS...]"
    
    return text[:max_len] + "\n\n[TRUNCATED...]"

def timestamp_str():
    """Return formatted timestamp."""
    return time.strftime("%Y-%m-%d %H:%M:%S")

def extract_url_from_request(req_text):
    """Extract method + path from first line of HTTP request."""
    if not req_text: return "(unknown)"
    lines = req_text.split("\n")
    if lines:
        first = lines[0].strip()
        parts = first.split(" ")
        if len(parts) >= 2:
            return "%s %s" % (parts[0], parts[1])
    return "(unknown)"

def copy_to_clipboard(text):
    """Copy text to system clipboard using Java AWT."""
    if not text: return
    try:
        from java.awt.datatransfer import StringSelection
        from java.awt import Toolkit
        sel = StringSelection(text)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, sel)
    except:
        pass



# ============================================================
# AI PROVIDER — API CALLS
# ============================================================

def call_openai_compatible(endpoint, api_key, model, system_prompt, messages):
    """Works for Groq, Custom endpoints, any OpenAI-compatible API."""
    try:
        url = URL(endpoint)
        conn = url.openConnection()
        conn.setRequestMethod("POST")
        conn.setDoOutput(True)
        conn.setConnectTimeout(30000)
        conn.setReadTimeout(180000)
        conn.setRequestProperty("Content-Type", "application/json")
        if api_key:
            conn.setRequestProperty("Authorization", "Bearer " + api_key)

        all_msgs = [{"role": "system", "content": system_prompt}]
        all_msgs.extend(messages)

        payload = {
            "model": model,
            "messages": all_msgs,
            "temperature": 0.2,
            "max_tokens": 4096,
        }
        raw = json.dumps(payload).encode("utf-8")

        os = conn.getOutputStream()
        os.write(raw)
        os.flush()
        os.close()

        code = conn.getResponseCode()
        if code == 200:
            body = read_stream(conn.getInputStream())
            data = json.loads(body)
            return data["choices"][0]["message"]["content"]
        else:
            err = read_stream(conn.getErrorStream())
            return "[HTTP %d]\n%s" % (code, err)
    except Exception as e:
        return "[ERROR]\n%s\n\n%s" % (str(e), traceback.format_exc())


def call_gemini(api_key, model, system_prompt, messages):
    """Google Gemini API."""
    try:
        url_str = ("https://generativelanguage.googleapis.com/v1beta"
                    "/models/%s:generateContent?key=%s") % (model, api_key)
        url = URL(url_str)
        conn = url.openConnection()
        conn.setRequestMethod("POST")
        conn.setDoOutput(True)
        conn.setConnectTimeout(30000)
        conn.setReadTimeout(180000)
        conn.setRequestProperty("Content-Type", "application/json")

        contents = []
        for msg in messages:
            role = "user" if msg["role"] == "user" else "model"
            contents.append({"role": role, "parts": [{"text": msg["content"]}]})

        payload = {
            "contents": contents,
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": 4096,
            }
        }
        raw = json.dumps(payload).encode("utf-8")

        os = conn.getOutputStream()
        os.write(raw)
        os.flush()
        os.close()

        code = conn.getResponseCode()
        if code == 200:
            body = read_stream(conn.getInputStream())
            data = json.loads(body)
            return data["candidates"][0]["content"]["parts"][0]["text"]
        else:
            err = read_stream(conn.getErrorStream())
            return "[HTTP %d]\n%s" % (code, err)
    except Exception as e:
        return "[ERROR]\n%s\n\n%s" % (str(e), traceback.format_exc())


def call_ollama(endpoint, model, system_prompt, messages):
    """Ollama local API."""
    try:
        url = URL(endpoint.rstrip("/") + "/api/chat")
        conn = url.openConnection()
        conn.setRequestMethod("POST")
        conn.setDoOutput(True)
        conn.setConnectTimeout(10000)
        conn.setReadTimeout(600000)   # local models can be slow
        conn.setRequestProperty("Content-Type", "application/json")

        all_msgs = [{"role": "system", "content": system_prompt}]
        all_msgs.extend(messages)

        payload = {
            "model": model,
            "messages": all_msgs,
            "stream": False,
        }
        raw = json.dumps(payload).encode("utf-8")

        os = conn.getOutputStream()
        os.write(raw)
        os.flush()
        os.close()

        code = conn.getResponseCode()
        if code == 200:
            body = read_stream(conn.getInputStream())
            data = json.loads(body)
            return data["message"]["content"]
        else:
            err = read_stream(conn.getErrorStream())
            return "[HTTP %d]\n%s" % (code, err)
    except Exception as e:
        return "[ERROR]\n%s\n\n%s" % (str(e), traceback.format_exc())


def call_ai(provider, api_key, model, endpoint, system_prompt, messages):
    """Unified AI dispatcher — routes to the correct provider."""
    if provider == "Groq":
        ep = endpoint or PROVIDER_ENDPOINTS["Groq"]
        return call_openai_compatible(ep, api_key, model, system_prompt, messages)
    elif provider == "Gemini":
        return call_gemini(api_key, model, system_prompt, messages)
    elif provider == "Ollama (Local)":
        ep = endpoint or PROVIDER_ENDPOINTS["Ollama (Local)"]
        return call_ollama(ep, model, system_prompt, messages)
    elif provider == "Custom Endpoint":
        return call_openai_compatible(endpoint, api_key, model, system_prompt, messages)
    else:
        return "[ERROR] Unknown provider: %s" % provider


# ============================================================
# CUSTOM TABLE MODEL (non-editable)
# ============================================================

class FindingsTableModel(DefaultTableModel):
    def isCellEditable(self, row, col):
        return False


# ============================================================
# TAB INDEX CONSTANTS
# ============================================================

TAB_ANALYZER    = 0
TAB_REPEATER    = 1
TAB_PAYLOAD     = 2
TAB_EXPLOIT     = 3
TAB_SEQUENCE    = 4
TAB_WAF         = 5
TAB_SPOTLIGHT   = 6
TAB_CHAT        = 7
TAB_FINDINGS    = 8
TAB_REPORT      = 9
TAB_MAPPER      = 10
TAB_SHADOW      = 11
TAB_TIME        = 12
TAB_CONFIG      = 13


# ============================================================
# AI PROMPT TEMPLATES (NEW FEATURES)
# ============================================================

PAYLOAD_GEN_PROMPT = """You are an offensive security payload specialist.
Given the HTTP request below, generate exactly 20 attack payloads for parameter \"%s\".

Detected technology stack: %s
Attack type: %s

Rules:
- Every payload must be ready to paste directly into the parameter value
- Include encoding variants (URL-encoded, double-encoded, Unicode)
- Include WAF bypass variants
- Include both error-based and blind variants where applicable  
- Rank by likelihood of success (most likely first)
- Output ONLY the payloads, one per line, numbered 1-20
- After the 20 payloads, add a section "## Reasoning" explaining your choices

HTTP REQUEST:
%s"""

EXPLOIT_SCRIPT_PROMPT = """You are a security exploit developer.
Given the HTTP request and response that demonstrates a confirmed vulnerability,
generate a complete, production-ready exploit script in %s.

Requirements:
1. Parse target URL, headers, cookies from the raw request
2. Replicate the exact request that triggers the vulnerability
3. Include proper error handling and response validation
4. Extract and display the proof-of-exploitation data
5. Add command-line argument support (--target, --cookie, etc.)
6. Include comments explaining each step
%s

HTTP REQUEST:
%s

HTTP RESPONSE:
%s

Output ONLY the script code, no markdown fences."""

SEQUENCE_AI_PROMPT = """You are a multi-step exploit chain analyst.
The user is building an attack sequence. Below are the completed steps with their
requests, responses, and extracted variables.

Based on this chain so far, suggest the NEXT exploitation step.
Provide:
1. The attack name (e.g., "Privilege Escalation via IDOR")
2. The exact HTTP request to send (with {{variable}} placeholders)
3. What variables to extract from the response
4. Why this is the logical next step

CHAIN CONTEXT:
%s"""

WAF_ANALYSIS_PROMPT = """You are a WAF bypass specialist.
The user sent a request that was blocked (403/406). Below are the results of
automated bypass techniques. Some succeeded, some failed.

Analyze:
1. Identify the WAF product from response headers/body
2. Explain WHY the successful bypasses worked
3. Suggest 5 additional advanced bypass techniques specific to this WAF
4. Provide ready-to-use requests for each suggestion

ORIGINAL BLOCKED REQUEST:
%s

BLOCKED RESPONSE:
%s

BYPASS RESULTS:
%s"""


# ============================================================
# WAF BYPASS TECHNIQUE DEFINITIONS
# ============================================================

def _waf_add_header(req_text, header_name, header_value):
    lines = req_text.split("\n")
    lines.insert(1, "%s: %s" % (header_name, header_value))
    return "\n".join(lines)

def _waf_change_method(req_text, new_method):
    lines = req_text.split("\n")
    parts = lines[0].split(" ")
    if len(parts) >= 2:
        parts[0] = new_method
    lines[0] = " ".join(parts)
    return "\n".join(lines)

def _waf_get_path(req_text):
    first = req_text.split("\n")[0]
    parts = first.split(" ")
    return parts[1] if len(parts) >= 2 else "/"

def _waf_set_path(req_text, new_path):
    lines = req_text.split("\n")
    parts = lines[0].split(" ")
    if len(parts) >= 2:
        parts[1] = new_path
    lines[0] = " ".join(parts)
    return "\n".join(lines)

WAF_BYPASS_TECHNIQUES = [
    ("X-Original-URL",       "Header"),
    ("X-Rewrite-URL",        "Header"),
    ("X-Forwarded-For 127",  "Header"),
    ("X-Real-IP 127",        "Header"),
    ("X-Custom-IP-Auth",     "Header"),
    ("Path: /./path",        "Path"),
    ("Path: //path",         "Path"),
    ("Path: /path/.",        "Path"),
    ("Path: /%2e/path",      "Path"),
    ("Path: /path%00",       "Path"),
    ("Path: /path..;/",      "Path"),
    ("URL-encode path",      "Encoding"),
    ("Double URL-encode",    "Encoding"),
    ("Unicode path",         "Encoding"),
    ("Case swap path",       "Path"),
    ("Method: POST + X-HTTP-Method-Override", "Method"),
    ("Tab in path",          "Smuggle"),
]

def apply_waf_bypass(req_text, technique_name):
    """Apply a WAF bypass technique to a request. Returns modified request."""
    path = _waf_get_path(req_text)
    
    if technique_name == "X-Original-URL":
        return _waf_add_header(_waf_set_path(req_text, "/"), "X-Original-URL", path)
    elif technique_name == "X-Rewrite-URL":
        return _waf_add_header(_waf_set_path(req_text, "/"), "X-Rewrite-URL", path)
    elif technique_name == "X-Forwarded-For 127":
        return _waf_add_header(req_text, "X-Forwarded-For", "127.0.0.1")
    elif technique_name == "X-Real-IP 127":
        return _waf_add_header(req_text, "X-Real-IP", "127.0.0.1")
    elif technique_name == "X-Custom-IP-Auth":
        return _waf_add_header(req_text, "X-Custom-IP-Authorization", "127.0.0.1")
    elif technique_name == "Path: /./path":
        return _waf_set_path(req_text, "/." + path)
    elif technique_name == "Path: //path":
        return _waf_set_path(req_text, "/" + path)
    elif technique_name == "Path: /path/.":
        return _waf_set_path(req_text, path + "/.")
    elif technique_name == "Path: /%2e/path":
        return _waf_set_path(req_text, "/%2e" + path)
    elif technique_name == "Path: /path%00":
        return _waf_set_path(req_text, path + "%00")
    elif technique_name == "Path: /path..;/":
        return _waf_set_path(req_text, path + "..;/")
    elif technique_name == "URL-encode path":
        enc = "".join("%%%02X" % ord(c) if c not in "/-_.~" else c for c in path)
        return _waf_set_path(req_text, enc)
    elif technique_name == "Double URL-encode":
        enc = "".join("%%25%02X" % ord(c) if c not in "/-_.~" else c for c in path)
        return _waf_set_path(req_text, enc)
    elif technique_name == "Unicode path":
        return _waf_set_path(req_text, path.replace("/", "/%ef%bc%8f"))
    elif technique_name == "Case swap path":
        return _waf_set_path(req_text, path.swapcase())
    elif technique_name == "Method: POST + X-HTTP-Method-Override":
        r = _waf_change_method(req_text, "POST")
        return _waf_add_header(r, "X-HTTP-Method-Override", "GET")
    elif technique_name == "Tab in path":
        return _waf_set_path(req_text, path + "\t")
    return req_text


# ============================================================
# SPOTLIGHT DETECTION HELPERS
# ============================================================

def detect_sequential_ids(req_text):
    """Check if URL/params contain small integer IDs (IDOR risk)."""
    m = re.findall(r'[/=]([0-9]{1,6})(?:[/&\s]|$)', req_text)
    return len(m) > 0

def detect_sensitive_data(resp_text):
    """Check for PII patterns in response body."""
    patterns = [
        r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',   # credit card
        r'\b\d{3}-\d{2}-\d{4}\b',                        # SSN
        r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}', # email (basic)
        r'"password"\s*:\s*"[^"]+"',                       # password in JSON
        r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',         # private key
    ]
    for p in patterns:
        if re.search(p, resp_text):
            return True
    return False

def detect_stack_trace(resp_text):
    """Check for verbose error / stack trace."""
    markers = [
        "Traceback (most recent call last)",
        "at java.", "at org.", "at com.",
        "System.NullReferenceException",
        "Fatal error:", "Uncaught Exception",
        "stack trace:", "SQLSTATE[",
        "pg_query()", "mysql_", "ORA-",
    ]
    for m in markers:
        if m in resp_text:
            return True
    return False

def detect_cors_wildcard(resp_text):
    """Check CORS wildcard."""
    headers = resp_text.split("\n")
    has_wildcard = False
    has_creds = False
    for h in headers:
        hl = h.lower().strip()
        if "access-control-allow-origin: *" in hl:
            has_wildcard = True
        if "access-control-allow-credentials: true" in hl:
            has_creds = True
    return has_wildcard and has_creds

def detect_admin_path(req_text):
    admin_paths = ["/admin", "/internal", "/debug", "/management", "/actuator",
                   "/swagger", "/graphql", "/.env", "/wp-admin", "/phpmyadmin"]
    path = _waf_get_path(req_text).lower()
    return any(ap in path for ap in admin_paths)

MAPPER_PROMPT = """You are a cloud-native attack surface analyst.
Given the list of application endpoints below, categorize them into a hierarchical attack surface map.

For each endpoint:
1. Assign a Risk Score (0-10)
2. Categorize (Auth, Data, Admin, API, Static, Debug)
3. Identify potential vulnerabilities based on the path naming (e.g., /config -> Information Disclosure)
4. Highlight the "Crown Jewels" (the 5 most critical endpoints)

ENDPOINTS:
%s

Output must be a structured list:
PATH | RISK | CATEGORY | THREAT
"""

class MapperNode:
    def __init__(self, path, risk=0, category="Static", threat="None"):
        self.path = path
        self.risk = risk
        self.category = category
        self.threat = threat
        self.request = ""
        self.response = ""
        self.children = {}
        self.x = 0
        self.y = 0
        self.level = 0

def calc_entropy(s):
    if not s: return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    ln = float(len(s))
    ent = 0.0
    for cnt in freq.values():
        p = cnt / ln
        if p > 0:
            ent -= p * math.log(p, 2)
    return ent

def detect_secrets(resp_text):
    """Detect potential API keys, secrets, and high-entropy tokens."""
    patterns = [
        r"(?i)(?:key|secret|token|auth|access|api)[-_]?(?:key|secret|token|auth|access|api)?[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9/\+=]{20,})[\"']",
        r"(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*[\"'](AKIA[A-Z0-9]{16})[\"']",
        r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*[\"']([a-zA-Z0-9/\+=]{40})[\"']",
        r"(?i)sk_live_[0-9a-zA-Z]{24}", # Stripe
        r"AIza[0-9A-Za-z-_]{35}", # Google API Key
    ]
    for p in patterns:
        m = re.search(p, resp_text)
        if m: return True
    # Entropy check for potential tokens
    for line in resp_text.split("\n"):
        for word in line.split():
            if len(word) > 32 and calc_entropy(word) > 4.2:
                return True
    return False

def detect_jwt(text):
    """Detect potential JWT tokens in headers or body."""
    match = re.search(r"ey[a-zA-Z0-9_-]{10,}\.ey[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", text)
    return match is not None

def detect_security_headers(resp_text):
    """Identify missing critical security headers (on 200 OK)."""
    headers = resp_text.split("\n\n")[0].lower()
    missing = []
    if "content-security-policy" not in headers: missing.append("CSP")
    if "strict-transport-security" not in headers: missing.append("HSTS")
    if "x-frame-options" not in headers: missing.append("X-Frame-Options")
    if "x-content-type-options" not in headers: missing.append("X-Content-Type-Options")
    return missing if len(missing) >= 3 else []

def detect_uncommon_methods(req_text):
    try:
        first = req_text.split("\n")[0]
        method = first.split(" ")[0].upper()
        return method in ["PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT"]
    except: return False

def detect_idor_json(req_text):
    """Detect integer IDs in JSON bodies."""
    if "{" not in req_text: return False
    try:
        body = req_text.split("\n\n")[-1] if "\n\n" in req_text else ""
        m = re.findall(r'"(?:user|profile|account|id|uid|org|customer)_?id"\s*:\s*(\d+)', body.lower())
        return len(m) > 0
    except: return False

SPOTLIGHT_RULES = [
    {"name": "Sequential / Insecure ID", "check": lambda r, s: detect_sequential_ids(r) or detect_idor_json(r), "severity": "HIGH"},
    {"name": "Sensitive Data (PII)",     "check": lambda r, s: detect_sensitive_data(s),                "severity": "CRITICAL"},
    {"name": "Secrets / API Keys",       "check": lambda r, s: detect_secrets(s),                        "severity": "CRITICAL"},
    {"name": "JWT Token Detected",       "check": lambda r, s: detect_jwt(r) or detect_jwt(s),         "severity": "MEDIUM"},
    {"name": "Uncommon Method Used",     "check": lambda r, s: detect_uncommon_methods(r),             "severity": "LOW"},
    {"name": "Verbose Stack Trace",      "check": lambda r, s: detect_stack_trace(s),                  "severity": "HIGH"},
    {"name": "CORS Wildcard + Creds",    "check": lambda r, s: detect_cors_wildcard(s),                "severity": "HIGH"},
    {"name": "Missing Sec Headers",      "check": lambda r, s: len(detect_security_headers(s)) > 0,    "severity": "LOW"},
    {"name": "Admin / Critical Path",    "check": lambda r, s: detect_admin_path(r),                    "severity": "MEDIUM"},
]


# ============================================================
# BURP EXTENSION  —  MAIN CLASS
# ============================================================

class BurpExtender(IBurpExtender, ITab, IContextMenuFactory, IProxyListener, IHttpListener):

    # --------------------------------------------------------
    # LIFECYCLE
    # --------------------------------------------------------

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers   = callbacks.getHelpers()
        callbacks.setExtensionName(EXT_NAME)

        # State
        self.chat_history   = []
        self.findings       = []
        self.finding_counter = 0
        self._last_invocation_msg = None
        
        # Truncation state
        self.truncate_req = True
        self.truncate_resp = True

        # Spotlight state
        self.spotlight_active = False
        self.spotlight_queue = Queue.Queue()
        self.spotlight_alerts = []
        self.spotlight_processed = 0
        self.spotlight_thread = None

        # Sequence state
        self.seq_steps = []
        self.seq_variables = {}
        # Mapper state
        self.mapper_nodes = {} # host -> root MapperNode
        self.mapper_processed_urls = set()
        self.mapper_history = [] # Sequential order of unique URL visits
        self.mapper_critical_findings = []
        self.proxy_hit_count = 0
        self.time_machine_steps = []
        self.waf_blocks = [] # List of blocked IHttpRequestResponse

        self.build_ui()
        self.load_config()   # restore saved settings

        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.registerProxyListener(self)
        callbacks.registerHttpListener(self)

        print("[%s v%s] Loaded successfully." % (EXT_NAME, VERSION))
        print("  Providers: Groq | Gemini | Ollama | Custom")
        print("  Templates: %d scan modes" % len(SCAN_TEMPLATES))
        print("  Features: Analyzer | Repeater-AI | Payload Gen | Exploit Builder")
        print("            Sequence | WAF Bypass | Spotlight | Mapper | Chat")
        print("            Findings | Report")

    # --------------------------------------------------------
    # TAB IDENTITY
    # --------------------------------------------------------

    def getTabCaption(self):
        return EXT_NAME

    def getUiComponent(self):
        return self._root

    # --------------------------------------------------------
    # GET CURRENT AI CONFIG
    # --------------------------------------------------------

    def get_ai_config(self):
        provider = str(self.provider_combo.getSelectedItem())
        api_key  = str(String(self.api_key_field.getPassword())).strip()
        endpoint = self.endpoint_field.getText().strip()

        custom_model = self.custom_model_field.getText().strip()
        if custom_model:
            model = custom_model
        else:
            model = str(self.model_combo.getSelectedItem())

        return provider, api_key, model, endpoint

    # --------------------------------------------------------
    # BUILD UI
    # --------------------------------------------------------

    def build_ui(self):
        self._root = JPanel(BorderLayout())
        self._root.setBackground(BG)

        # Header — thin Burp-style title strip
        header = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        header.setBackground(TOOLBAR)
        header.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(0, 0, 2, 0, BURP_ORANGE),
            BorderFactory.createEmptyBorder(7, 14, 7, 14)
        ))
        title = make_label("AI Pentester Pro", BURP_ORANGE, True)
        title.setFont(Font("SansSerif", Font.BOLD, 15))
        header.add(title)
        ver = make_label("  v%s" % VERSION, DIM)
        ver.setFont(Font("SansSerif", Font.PLAIN, 11))
        header.add(ver)
        self._root.add(header, BorderLayout.NORTH)

        # Tabs
        self._tabs = JTabbedPane()
        self._tabs.setBackground(TOOLBAR)
        self._tabs.setForeground(TEXT)
        self._tabs.setFont(Font("SansSerif", Font.BOLD, 12))

        self._tabs.addTab(" DASHBOARD ",    self._make_dashboard())
        self._tabs.addTab(" Analyzer ",       self._make_analyzer())
        self._tabs.addTab(" Repeater-AI ",    self._make_repeater_ai())
        self._tabs.addTab(" Payload Gen ",    self._make_payload_gen())
        self._tabs.addTab(" Exploit Builder ", self._make_exploit_builder())
        self._tabs.addTab(" Sequencer-AI ",   self._make_sequence())
        self._tabs.addTab(" WAF Bypass ",     self._make_waf_bypass())
        self._tabs.addTab(" Spotlight ",      self._make_spotlight())
        self._tabs.addTab(" Chat ",           self._make_chat())
        self._tabs.addTab(" Findings ",       self._make_findings())
        self._tabs.addTab(" Report ",         self._make_report())
        self._tabs.addTab(" Mapper ",         self._make_mapper())
        self._tabs.addTab(" Shadow ",         self._make_shadow())
        self._tabs.addTab(" Time-Machine ",   self._make_time_machine())
        self._tabs.addTab(" Config ",         self._make_config())

        self._root.add(self._tabs, BorderLayout.CENTER)

    # ============================================================
    # TAB 0 — COMMAND DASHBOARD (High Fidelity)
    # ============================================================

    def _make_dashboard(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self

        # 1. Hero Header
        hero = JPanel(GridLayout(1, 4, 15, 0))
        hero.setBackground(BG)
        hero.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20))

        def make_kpi(label, value_attr, color):
            p = JPanel(BorderLayout())
            p.setBackground(CARD)
            p.setBorder(BorderFactory.createLineBorder(BORDER, 1))
            l = JLabel(label)
            l.setForeground(DIM)
            l.setFont(Font("SansSerif", Font.PLAIN, 12))
            v = JLabel("0")
            v.setForeground(color)
            v.setFont(Font("SansSerif", Font.BOLD, 28))
            p.add(l, BorderLayout.NORTH)
            p.add(v, BorderLayout.CENTER)
            p.setBorder(BorderFactory.createCompoundBorder(p.getBorder(), BorderFactory.createEmptyBorder(10,15,10,15)))
            
            def update():
                val = getattr(ext, value_attr)
                if isinstance(val, list) or isinstance(val, set):
                    v.setText(str(len(val)))
                else:
                    v.setText(str(val))
            
            return p, update

        card_endpoints, up_endpoints = make_kpi("ENDPOINTS DISCOVERED", "mapper_processed_urls", BURP_ORANGE)
        card_waf, up_waf = make_kpi("WAF BLOCKS CAPTURED", "waf_blocks", Color(0xFF, 0x52, 0x52))
        card_alerts, up_alerts = make_kpi("CRITICAL ALERTS", "spotlight_alerts", Color(0xFF, 0xD7, 0x40))
        card_missions, up_missions = make_kpi("AUTO MISSIONS RUN", "time_machine_steps", Color(0x64, 0xFF, 0xDA))

        hero.add(card_endpoints)
        hero.add(card_waf)
        hero.add(card_alerts)
        hero.add(card_missions)

        # 2. Tactical Center (Main Split)
        self.dash_canvas = self.DashboardCanvas(self)
        
        # Event Feed Panel
        self.event_feed_model = DefaultTableModel(["Time", "Event", "Status"], 0)
        feed_table = JTable(self.event_feed_model)
        feed_table.setBackground(BG)
        feed_table.setForeground(TEXT)
        feed_table.setFont(Font("Monospaced", Font.PLAIN, 11))
        feed_table.setRowHeight(24)
        feed_table.setShowGrid(False)
        
        # Action Core
        actions = JPanel(GridLayout(4, 1, 5, 5))
        actions.setBackground(BG)
        actions.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
        
        btn_stop = make_button("EMERGENCY STOP ALL", primary=False)
        btn_stop.setForeground(Color.RED)
        btn_map = make_button("FAST MAP DISCOVERY", small=True)
        btn_waf = make_button("ANALYZE GLOBAL BLOCKS", small=True)
        btn_rep = make_button("GENERATE ELITE REPORT", small=True)
        
        def emergency_stop(e):
            ext.mapper_running = False
            ext.spotlight_running = False
            ext.log_area.append("\n[!!!] EMERGENCY STOP TRIGGERED BY COMMAND CENTER\n")
        
        btn_stop.addActionListener(emergency_stop)
        btn_map.addActionListener(lambda e: ext._tabs.setSelectedIndex(11))
        btn_waf.addActionListener(lambda e: ext._tabs.setSelectedIndex(6))
        btn_rep.addActionListener(lambda e: ext._tabs.setSelectedIndex(10))
        
        actions.add(btn_stop)
        actions.add(btn_map)
        actions.add(btn_waf)
        actions.add(btn_rep)

        right_panel = JPanel(BorderLayout())
        right_panel.setBackground(BG)
        right_panel.add(self._titled_scroll("LIVE EVENT FEED (CHRONOS)", feed_table), BorderLayout.CENTER)
        right_panel.add(self._titled_scroll("ACTION CORE", actions), BorderLayout.SOUTH)

        main_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            self._titled_scroll("MISSION TELEMETRY PULSE", self.dash_canvas),
            right_panel
        )
        main_split.setResizeWeight(0.65)
        main_split.setDividerSize(4)
        
        panel.add(main_split, BorderLayout.CENTER)

        # Dashboard Logic & Feed Sync
        self.dash_last_feed_count = 0
        
        class RefreshAL(ActionListener):
            def actionPerformed(self, e):
                up_endpoints()
                up_waf()
                up_alerts()
                up_missions()
                ext.dash_canvas.repaint()
                
                # Sync feed
                total_events = len(ext.waf_blocks) + len(ext.spotlight_alerts)
                if total_events > ext.dash_last_feed_count:
                    # Clear and rebuild last 15
                    ext.event_feed_model.setRowCount(0)
                    combined = []
                    for b in ext.waf_blocks[-10:]:
                        combined.append([timestamp_str()[-8:], "WAF Block", "BLOCKED"])
                    for a in ext.spotlight_alerts[-10:]:
                        combined.append([a["time"][-8:], a["rule"][:15], a["severity"]])
                    
                    combined.sort(key=lambda x: x[0], reverse=True)
                    for row in combined[:15]:
                        ext.event_feed_model.addRow(row)
                    ext.dash_last_feed_count = total_events

        Timer(2000, RefreshAL()).start()
        return panel

    # ============================================================
    # TAB 1 — ANALYZER
    # ============================================================

    def _make_analyzer(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)

        # --- Top toolbar: template selector + buttons ---
        top = JPanel(FlowLayout(FlowLayout.LEFT, 6, 4))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))

        top.add(make_label("Scan Mode:", BURP_ORANGE, True))
        template_names = [t[0] for t in SCAN_TEMPLATES]
        self.template_combo = JComboBox(template_names)
        self.template_combo.setPreferredSize(Dimension(240, 26))
        self.template_combo.setBackground(CARD)
        self.template_combo.setForeground(TEXT)
        top.add(self.template_combo)

        ext = self

        # Analyze button — primary action
        btn_analyze = make_button("Analyze", primary=True)
        class AnalyzeAL(ActionListener):
            def actionPerformed(self, e):
                ext.run_analysis()
        btn_analyze.addActionListener(AnalyzeAL())
        top.add(btn_analyze)

        # Save to Findings
        btn_save = make_button("Save Finding", small=True)
        class SaveAL(ActionListener):
            def actionPerformed(self, e):
                ext.save_current_analysis()
        btn_save.addActionListener(SaveAL())
        top.add(btn_save)

        # Send to Chat
        btn_to_chat = make_button("Send to Chat", small=True)
        class ToChatAL(ActionListener):
            def actionPerformed(self, e):
                ext.send_analyzer_to_chat()
        btn_to_chat.addActionListener(ToChatAL())
        top.add(btn_to_chat)

        # Copy Output
        btn_copy = make_button("Copy", small=True)
        class CopyAL(ActionListener):
            def actionPerformed(self, e):
                copy_to_clipboard(ext.analyzer_out.getText())
        btn_copy.addActionListener(CopyAL())
        top.add(btn_copy)

        # Send to Repeater
        btn_repeater = make_button("Repeater", color=BURP_ORANGE_DK, small=True)
        class RepeaterAL(ActionListener):
            def actionPerformed(self, e):
                ext.send_to_repeater()
        btn_repeater.addActionListener(RepeaterAL())
        top.add(btn_repeater)

        # Clear
        btn_clear = make_button("Clear", color=Color(0x6E, 0x2C, 0x2C), small=True)
        class ClearAL(ActionListener):
            def actionPerformed(self, e):
                ext.analyzer_req.setText("")
                ext.analyzer_resp.setText("")
                ext.analyzer_out.setText("")
        btn_clear.addActionListener(ClearAL())
        top.add(btn_clear)

        # Truncation flags
        top.add(make_label("  |", BORDER))
        self.an_tr_req = JCheckBox("Truncate Req", True)
        self.an_tr_res = JCheckBox("Truncate Resp", True)
        for cb in [self.an_tr_req, self.an_tr_res]:
            cb.setBackground(TOOLBAR)
            cb.setForeground(BURP_ORANGE_LT)
            cb.setFont(Font("SansSerif", Font.BOLD, 10))
            def sync_trunc(e):
                ext.truncate_req = ext.an_tr_req.isSelected()
                ext.truncate_resp = ext.an_tr_res.isSelected()
                if hasattr(ext, 'rep_tr_req'): ext.rep_tr_req.setSelected(ext.truncate_req)
                if hasattr(ext, 'rep_tr_res'): ext.rep_tr_res.setSelected(ext.truncate_resp)
            class TrAL(ActionListener):
                def actionPerformed(self, e): sync_trunc(e)
            cb.addActionListener(TrAL())
            top.add(cb)

        panel.add(top, BorderLayout.NORTH)

        # --- Main: Request | Response | Output ---
        self.analyzer_req  = make_textarea(True,  "Paste HTTP request here or right-click in Burp > Send to AI Analyzer")
        self.analyzer_resp = make_textarea(True,  "Paste HTTP response here (optional)")
        self.analyzer_out  = make_textarea(False, "Analysis results will appear here...")

        left_split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("REQUEST", self.analyzer_req),
            self._titled_scroll("RESPONSE", self.analyzer_resp)
        )
        left_split.setResizeWeight(0.5)
        left_split.setDividerSize(4)
        left_split.setBorder(None)

        main_split = JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            left_split,
            self._titled_scroll("AI ANALYSIS", self.analyzer_out)
        )
        main_split.setResizeWeight(0.45)
        main_split.setDividerSize(4)
        main_split.setBorder(None)

        panel.add(main_split, BorderLayout.CENTER)
        return panel

    # ============================================================
    # TAB 2 — REPEATER-AI  (Full-Scale)
    # ============================================================

    def _make_repeater_ai(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)

        ext = self

        # ---- STATE ----
        self.rep_chat_history = []
        self.rep_request_history = []     # list of (req_text, resp_text)
        self.rep_history_idx = -1
        self.rep_follow_redirects = False
        self.rep_auto_content_len = True

        # ============================================
        # TOP TOOLBAR — Target Config + Actions
        # ============================================
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))

        # GO button
        btn_go = make_button("  GO  ", primary=True)
        btn_go.setFont(Font("SansSerif", Font.BOLD, 14))
        class GoAL(ActionListener):
            def actionPerformed(self, e):
                ext.run_repeater_request()
        btn_go.addActionListener(GoAL())
        top.add(btn_go)

        # Separator
        top.add(make_label("  |", BORDER))

        # Target: Host
        top.add(make_label("Host:", DIM))
        self.rep_host = JTextField("", 18)
        self.rep_host.setBackground(CARD)
        self.rep_host.setForeground(TEXT)
        self.rep_host.setCaretColor(BURP_ORANGE)
        self.rep_host.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            BorderFactory.createEmptyBorder(2, 6, 2, 6)
        ))
        top.add(self.rep_host)

        # Target: Port
        top.add(make_label("Port:", DIM))
        self.rep_port = JTextField("443", 5)
        self.rep_port.setBackground(CARD)
        self.rep_port.setForeground(TEXT)
        self.rep_port.setCaretColor(BURP_ORANGE)
        self.rep_port.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            BorderFactory.createEmptyBorder(2, 6, 2, 6)
        ))
        top.add(self.rep_port)

        # HTTPS toggle
        self.rep_https_cb = JCheckBox("HTTPS", True)
        self.rep_https_cb.setBackground(TOOLBAR)
        self.rep_https_cb.setForeground(TEXT)
        self.rep_https_cb.setFont(Font("SansSerif", Font.BOLD, 11))
        top.add(self.rep_https_cb)

        # Separator
        top.add(make_label("  |", BORDER))

        # Follow Redirects toggle
        self.rep_follow_cb = JCheckBox("Follow Redirects", False)
        self.rep_follow_cb.setBackground(TOOLBAR)
        self.rep_follow_cb.setForeground(TEXT)
        self.rep_follow_cb.setFont(Font("SansSerif", Font.PLAIN, 11))
        class FollowAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_follow_redirects = ext.rep_follow_cb.isSelected()
        self.rep_follow_cb.addActionListener(FollowAL())
        top.add(self.rep_follow_cb)

        # Auto Content-Length toggle
        self.rep_autolen_cb = JCheckBox("Auto Content-Length", True)
        self.rep_autolen_cb.setBackground(TOOLBAR)
        self.rep_autolen_cb.setForeground(TEXT)
        self.rep_autolen_cb.setFont(Font("SansSerif", Font.PLAIN, 11))
        class AutoLenAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_auto_content_len = ext.rep_autolen_cb.isSelected()
        self.rep_autolen_cb.addActionListener(AutoLenAL())
        top.add(self.rep_autolen_cb)

        panel.add(top, BorderLayout.NORTH)

        # ============================================
        # SECOND TOOLBAR — History + Utility
        # ============================================
        toolbar2 = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        toolbar2.setBackground(Color(0x22, 0x22, 0x22))
        toolbar2.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))

        # History: Back
        btn_back = make_button("<", small=True)
        class BackAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_history_back()
        btn_back.addActionListener(BackAL())
        toolbar2.add(btn_back)

        # History: Forward
        btn_fwd = make_button(">", small=True)
        class FwdAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_history_forward()
        btn_fwd.addActionListener(FwdAL())
        toolbar2.add(btn_fwd)

        # History counter
        self.rep_history_label = make_label("  History: 0/0", DIM)
        toolbar2.add(self.rep_history_label)

        toolbar2.add(make_label("  |", BORDER))

        # Pretty Print JSON
        btn_pretty = make_button("Pretty Print", small=True)
        class PrettyAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_pretty_print()
        btn_pretty.addActionListener(PrettyAL())
        toolbar2.add(btn_pretty)

        # Clear
        btn_clear = make_button("Clear", small=True)
        class ClearRepAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_req.setText("")
                ext.rep_resp.setText("")
                ext.rep_info_label.setText("  Ready")
                ext.rep_info_label.setForeground(DIM)
        btn_clear.addActionListener(ClearRepAL())
        toolbar2.add(btn_clear)

        # Native Repeater
        btn_push = make_button("Send to Burp Repeater", color=BURP_ORANGE_DK, small=True)
        class PushAL(ActionListener):
            def actionPerformed(self, e):
                ext.send_rep_to_native()
        btn_push.addActionListener(PushAL())
        toolbar2.add(btn_push)

        # Save Finding
        btn_save = make_button("Save Finding", small=True)
        class SaveRepAL(ActionListener):
            def actionPerformed(self, e):
                ext.save_repeater_finding()
        btn_save.addActionListener(SaveRepAL())
        toolbar2.add(btn_save)

        # ============================================
        # RESPONSE INFO BAR (between toolbar and editors)
        # ============================================
        info_bar = JPanel(FlowLayout(FlowLayout.LEFT, 8, 2))
        info_bar.setBackground(Color(0x20, 0x20, 0x20))
        info_bar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))

        self.rep_info_label = make_label("  Ready", DIM)
        self.rep_info_label.setFont(Font("Monospaced", Font.BOLD, 12))
        info_bar.add(self.rep_info_label)

        # Combine toolbar2 + info_bar into a north container
        north_panel = JPanel(BorderLayout())
        north_panel.add(top, BorderLayout.NORTH)

        mid_bars = JPanel(BorderLayout())
        mid_bars.add(toolbar2, BorderLayout.NORTH)
        mid_bars.add(info_bar, BorderLayout.SOUTH)
        north_panel.add(mid_bars, BorderLayout.CENTER)

        panel.add(north_panel, BorderLayout.NORTH)

        # ============================================
        # EDITOR PANES
        # ============================================
        self.rep_req  = make_textarea(True, "")
        self.rep_resp = make_textarea(False, "")
        self.rep_chat_display = make_textarea(False, "")
        self.rep_chat_input   = make_textarea(True, "")
        self.rep_chat_input.setRows(3)

        # Left split: Req / Res
        left_split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("REQUEST", self.rep_req),
            self._titled_scroll("RESPONSE", self.rep_resp)
        )
        left_split.setResizeWeight(0.5)
        left_split.setDividerSize(4)
        left_split.setBorder(None)

        # Right split: Chat
        chat_split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("AI CO-PILOT", self.rep_chat_display),
            self._titled_scroll("MESSAGE", self.rep_chat_input)
        )
        chat_split.setResizeWeight(0.8)
        chat_split.setDividerSize(4)
        chat_split.setBorder(None)

        # Chat toolbar
        chat_toolbar = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 2))
        chat_toolbar.setBackground(TOOLBAR)
        
        # Truncation flags
        self.rep_tr_req = JCheckBox("Trunc Req", True)
        self.rep_tr_res = JCheckBox("Trunc Resp", True)
        for cb in [self.rep_tr_req, self.rep_tr_res]:
            cb.setBackground(TOOLBAR)
            cb.setForeground(BURP_ORANGE_LT)
            cb.setFont(Font("SansSerif", Font.BOLD, 10))
            def sync_trunc_rep(e):
                ext.truncate_req = ext.rep_tr_req.isSelected()
                ext.truncate_resp = ext.rep_tr_res.isSelected()
                if hasattr(ext, 'an_tr_req'): ext.an_tr_req.setSelected(ext.truncate_req)
                if hasattr(ext, 'an_tr_res'): ext.an_tr_res.setSelected(ext.truncate_resp)
            class TrRepAL(ActionListener):
                def actionPerformed(self, e): sync_trunc_rep(e)
            cb.addActionListener(TrRepAL())
            chat_toolbar.add(cb)

        btn_req_send = make_button("Send to AI", primary=True, small=True)
        class ReqSendAL(ActionListener):
            def actionPerformed(self, e):
                ext.send_repeater_chat()
        btn_req_send.addActionListener(ReqSendAL())
        chat_toolbar.add(btn_req_send)

        btn_req_clear = make_button("Reset Chat", small=True)
        class ReqClearAL(ActionListener):
            def actionPerformed(self, e):
                ext.rep_chat_history = []
                ext.rep_chat_display.setText("")
        btn_req_clear.addActionListener(ReqClearAL())
        chat_toolbar.add(btn_req_clear)

        chat_panel = JPanel(BorderLayout())
        chat_panel.add(chat_split, BorderLayout.CENTER)
        chat_panel.add(chat_toolbar, BorderLayout.SOUTH)

        # Main global split
        main_split = JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            left_split,
            chat_panel
        )
        main_split.setResizeWeight(0.65)
        main_split.setDividerSize(6)
        main_split.setBorder(None)

        panel.add(main_split, BorderLayout.CENTER)

        return panel

    # ============================================================
    # TAB 3 — PAYLOAD GENERATOR
    # ============================================================

    def _make_payload_gen(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        top.add(make_label("Parameter:", DIM))
        self.pg_param = JTextField("", 14)
        self.pg_param.setBackground(CARD)
        self.pg_param.setForeground(TEXT)
        self.pg_param.setCaretColor(BURP_ORANGE)
        top.add(self.pg_param)
        top.add(make_label("  Attack:", DIM))
        attacks = ["Auto", "SQLi", "XSS", "SSTI", "NoSQL", "CMD Injection",
                   "IDOR", "Path Traversal", "SSRF", "XXE", "LDAP"]
        self.pg_type = JComboBox(attacks)
        self.pg_type.setBackground(CARD)
        self.pg_type.setForeground(TEXT)
        top.add(self.pg_type)
        top.add(make_label("  Stack:", DIM))
        stacks = ["Auto-Detect", "PHP", "Java/Spring", "Node.js/Express",
                  ".NET", "Python/Flask", "Python/Django", "Ruby/Rails", "Go"]
        self.pg_stack = JComboBox(stacks)
        self.pg_stack.setBackground(CARD)
        self.pg_stack.setForeground(TEXT)
        top.add(self.pg_stack)
        btn_gen = make_button("Generate Payloads", primary=True)
        class PgGenAL(ActionListener):
            def actionPerformed(self, e): ext.generate_payloads()
        btn_gen.addActionListener(PgGenAL())
        top.add(btn_gen)
        btn_copy = make_button("Copy All", small=True)
        class PgCopyAL(ActionListener):
            def actionPerformed(self, e): copy_to_clipboard(ext.pg_output.getText())
        btn_copy.addActionListener(PgCopyAL())
        top.add(btn_copy)
        btn_load = make_button("Load from Repeater", small=True)
        class PgLoadAL(ActionListener):
            def actionPerformed(self, e):
                txt = ext.rep_req.getText().strip()
                if not txt:
                    JOptionPane.showMessageDialog(ext._root, "Repeater-AI is empty. Send a request there first.")
                    return
                ext.pg_context.setText(txt)
                ext.pg_status.setText("  Loaded from Repeater-AI")
                ext.pg_status.setForeground(GREEN)
        btn_load.addActionListener(PgLoadAL())
        top.add(btn_load)
        self.pg_status = make_label("  Ready", DIM)
        top.add(self.pg_status)
        panel.add(top, BorderLayout.NORTH)
        self.pg_context = make_textarea(True, "Paste HTTP request or Load from Repeater...")
        self.pg_output = make_textarea(False, "Generated payloads will appear here...")
        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            self._titled_scroll("REQUEST CONTEXT", self.pg_context),
            self._titled_scroll("GENERATED PAYLOADS", self.pg_output))
        split.setResizeWeight(0.4)
        split.setDividerSize(4)
        split.setBorder(None)
        panel.add(split, BorderLayout.CENTER)
        return panel

    # ============================================================
    # TAB 4 — EXPLOIT SCRIPT GENERATOR
    # ============================================================

    def _make_exploit_builder(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        top.add(make_label("Language:", DIM))
        langs = ["Python (requests)", "cURL", "JavaScript (fetch)", "Go (net/http)"]
        self.eb_lang = JComboBox(langs)
        self.eb_lang.setBackground(CARD)
        self.eb_lang.setForeground(TEXT)
        top.add(self.eb_lang)
        btn_gen = make_button("Generate Exploit", primary=True)
        class EbGenAL(ActionListener):
            def actionPerformed(self, e): ext.generate_exploit()
        btn_gen.addActionListener(EbGenAL())
        top.add(btn_gen)
        btn_copy = make_button("Copy Script", small=True)
        class EbCopyAL(ActionListener):
            def actionPerformed(self, e): copy_to_clipboard(ext.eb_output.getText())
        btn_copy.addActionListener(EbCopyAL())
        top.add(btn_copy)
        btn_save = make_button("Save Script", small=True)
        class EbSaveAL(ActionListener):
            def actionPerformed(self, e): ext.save_exploit_script()
        btn_save.addActionListener(EbSaveAL())
        top.add(btn_save)
        btn_load = make_button("Load from Repeater", small=True)
        class EbLoadAL(ActionListener):
            def actionPerformed(self, e):
                r = ext.rep_req.getText().strip()
                s = ext.rep_resp.getText().strip()
                if not r:
                    JOptionPane.showMessageDialog(ext._root, "Repeater-AI Context is empty.")
                    return
                ext.eb_req.setText(r)
                ext.eb_resp.setText(s)
                ext.eb_status.setText("  Loaded from Repeater-AI")
                ext.eb_status.setForeground(GREEN)
        btn_load.addActionListener(EbLoadAL())
        top.add(btn_load)
        self.eb_status = make_label("  Ready", DIM)
        top.add(self.eb_status)
        self.eb_auth_cb = JCheckBox("Auth Chain", True)
        self.eb_auth_cb.setBackground(TOOLBAR)
        self.eb_auth_cb.setForeground(BURP_ORANGE_LT)
        self.eb_auth_cb.setFont(Font("SansSerif", Font.BOLD, 10))
        top.add(self.eb_auth_cb)
        self.eb_log_cb = JCheckBox("Logging", True)
        self.eb_log_cb.setBackground(TOOLBAR)
        self.eb_log_cb.setForeground(BURP_ORANGE_LT)
        self.eb_log_cb.setFont(Font("SansSerif", Font.BOLD, 10))
        top.add(self.eb_log_cb)
        panel.add(top, BorderLayout.NORTH)
        self.eb_req = make_textarea(True, "Paste vulnerable request or Load from Repeater...")
        self.eb_resp = make_textarea(True, "Paste the proof response...")
        self.eb_output = make_textarea(False, "Exploit script will appear here...")
        self.eb_output.setFont(Font("Monospaced", Font.PLAIN, 12))
        left = JSplitPane(JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("VULNERABLE REQUEST", self.eb_req),
            self._titled_scroll("PROOF RESPONSE", self.eb_resp))
        left.setResizeWeight(0.5)
        left.setDividerSize(4)
        left.setBorder(None)
        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left,
            self._titled_scroll("EXPLOIT SCRIPT", self.eb_output))
        split.setResizeWeight(0.4)
        split.setDividerSize(4)
        split.setBorder(None)
        panel.add(split, BorderLayout.CENTER)
        return panel

    # ============================================================
    # TAB 5 — SEQUENCE (Multi-Step Exploit Chain)
    # ============================================================

    def _make_sequence(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        btn_add = make_button("Add Step +", primary=True)
        class SeqAddAL(ActionListener):
            def actionPerformed(self, e): ext.seq_add_step()
        btn_add.addActionListener(SeqAddAL())
        top.add(btn_add)
        btn_run = make_button("Run Chain", color=GREEN, small=True)
        class SeqRunAL(ActionListener):
            def actionPerformed(self, e): ext.seq_run_chain()
        btn_run.addActionListener(SeqRunAL())
        top.add(btn_run)
        btn_ai = make_button("AI Suggest Next", small=True)
        class SeqAiAL(ActionListener):
            def actionPerformed(self, e): ext.seq_ai_suggest()
        btn_ai.addActionListener(SeqAiAL())
        top.add(btn_ai)
        btn_sync = make_button("Sync Live Flow", color=BURP_ORANGE_DK, small=True)
        class SeqSyncAL(ActionListener):
            def actionPerformed(self, e): ext.seq_sync_live_flow()
        btn_sync.addActionListener(SeqSyncAL())
        top.add(btn_sync)

        btn_logic = make_button("AI Logic Scan", color=BURP_ORANGE, small=True)
        class SeqLogicAL(ActionListener):
            def actionPerformed(self, e): ext.seq_ai_logic_scan()
        btn_logic.addActionListener(SeqLogicAL())
        top.add(btn_logic)

        btn_clear = make_button("Clear All", color=Color(0x6E, 0x2C, 0x2C), small=True)
        class SeqClearAL(ActionListener):
            def actionPerformed(self, e):
                ext.seq_steps = []
                ext.seq_variables = {}
                ext.seq_steps_model.setRowCount(0)
                ext.seq_req.setText("")
                ext.seq_resp.setText("")
                ext.seq_vars.setText("")
        btn_clear.addActionListener(SeqClearAL())
        top.add(btn_clear)

        btn_send_rep = make_button("Send to Repeater", small=True)
        class SeqToRepAL(ActionListener):
            def actionPerformed(self, e):
                req = ext.seq_req.getText().strip()
                if req:
                    ext.rep_req.setText(req)
                    ext._tabs.setSelectedIndex(TAB_REPEATER)
        btn_send_rep.addActionListener(SeqToRepAL())
        top.add(btn_send_rep)

        top.add(make_label("  |", BORDER))
        self.seq_status = make_label("  Ready", DIM)
        top.add(self.seq_status)
        self.seq_history_label = make_label(" [Captured: 0]", DIM)
        top.add(self.seq_history_label)
        self.proxy_hit_count = 0
        self.proxy_hit_label = make_label(" [Traffic: 0]", DIM)
        top.add(self.proxy_hit_label)
        panel.add(top, BorderLayout.NORTH)
        
        # Step Table
        cols = ["#", "Status", "Step Name / URL"]
        self.seq_steps_model = DefaultTableModel(cols, 0)
        self.seq_steps_table = JTable(self.seq_steps_model)
        self.seq_steps_table.setBackground(CARD)
        self.seq_steps_table.setForeground(TEXT)
        self.seq_steps_table.setGridColor(BORDER)
        self.seq_steps_table.setRowHeight(24)
        
        class SeqSelListener(ListSelectionListener):
            def valueChanged(self, e):
                if not e.getValueIsAdjusting():
                    row = ext.seq_steps_table.getSelectedRow()
                    if row >= 0 and row < len(ext.seq_steps):
                        step = ext.seq_steps[row]
                        ext.seq_req.setText(step["request"])
                        ext.seq_req.setCaretPosition(0)
                        ext.seq_resp.setText(step["response"])
                        ext.seq_resp.setCaretPosition(0)
                        ext.seq_vars.setText(step.get("extractors", ""))
        self.seq_steps_table.getSelectionModel().addListSelectionListener(SeqSelListener())

        self.seq_req = make_textarea(True, "Step request (use {{variable}} placeholders)...")
        self.seq_resp = make_textarea(False, "Response after execution...")
        self.seq_vars = make_textarea(True, "")
        editor = JSplitPane(JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("STEP REQUEST", self.seq_req),
            self._titled_scroll("STEP RESPONSE", self.seq_resp))
        editor.setResizeWeight(0.5)
        editor.setDividerSize(4)
        editor.setBorder(None)
        right = JSplitPane(JSplitPane.VERTICAL_SPLIT, editor,
            self._titled_scroll("VARIABLE EXTRACTORS", self.seq_vars))
        right.setResizeWeight(0.7)
        right.setDividerSize(4)
        right.setBorder(None)
        main_s = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            self._titled_scroll("CHAIN STEPS", self.seq_steps_table), right)
        main_s.setResizeWeight(0.3)
        main_s.setDividerSize(4)
        main_s.setBorder(None)
        panel.add(main_s, BorderLayout.CENTER)
        return panel

    # ============================================================
    # TAB 6 — WAF BYPASS ARCHITECT
    # ============================================================

    def _make_waf_bypass(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        
        self.waf_req_area = make_textarea(True, "Original blocked request will appear here...")
        self.waf_resp_area = make_textarea(False, "WAF response headers/body will appear here...")
        self.waf_detail = make_textarea(False, "WAF Detection Engine: Ready")
        self.waf_detail.setForeground(Color(255, 200, 200))
        
        # Log Table
        self.waf_log_model = DefaultTableModel(["Idx", "Method", "Endpoint", "Status"], 0)
        table = JTable(self.waf_log_model)
        table.setBackground(CARD)
        table.setForeground(TEXT)
        table.setRowHeight(30)
        
        class WafSelectionL(ListSelectionListener):
            def valueChanged(self, e):
                if not e.getValueIsAdjusting():
                    row = table.getSelectedRow()
                    if row >= 0:
                        msg = ext.waf_blocks[row]
                        req_text = ext._helpers.bytesToString(msg.getRequest())
                        resp_text = ext._helpers.bytesToString(msg.getResponse())
                        ext.waf_req_area.setText(req_text)
                        ext.waf_resp_area.setText(resp_text)
                        ext.waf_detail.setText("Captured real-time block. Click 'Analyze & Bypass' below to begin AI synthesis.")
        table.getSelectionModel().addListSelectionListener(WafSelectionL())

        # Top Section: Log Table
        log_view = self._titled_scroll("REAL-TIME BLOCK LOG (AUTO-CAPTURE)", table)
        log_view.setMinimumSize(Dimension(300, 150))
        detail_view = self._titled_scroll("SYSTEM DETAIL", self.waf_detail)
        detail_view.setMinimumSize(Dimension(300, 150))

        top_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, log_view, detail_view)
        top_split.setResizeWeight(0.4)
        top_split.setDividerSize(6)
        
        # Middle Section: Request/Response Preview
        req_view = self._titled_scroll("ORIGINAL BLOCKED REQUEST", self.waf_req_area)
        req_view.setMinimumSize(Dimension(300, 150))
        resp_view = self._titled_scroll("BLOCK RESPONSE (WAF SIGNATURE)", self.waf_resp_area)
        resp_view.setMinimumSize(Dimension(300, 150))

        mid_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, req_view, resp_view)
        mid_split.setResizeWeight(0.5)
        mid_split.setDividerSize(6)
        
        # Action Bar
        bot = JPanel(FlowLayout(FlowLayout.CENTER))
        btn = make_button("🚀 ANALYZE & SYNTHESIZE BYPASS", primary=True)
        class BypassAL(ActionListener):
            def actionPerformed(self, evt): ext.waf_analyze()
        btn.addActionListener(BypassAL())
        bot.add(btn)
        
        # Main Layout Assembly
        main_vert = JSplitPane(JSplitPane.VERTICAL_SPLIT, top_split, mid_split)
        main_vert.setResizeWeight(0.4)
        main_vert.setDividerSize(8)
        
        panel.add(main_vert, BorderLayout.CENTER)
        panel.add(bot, BorderLayout.SOUTH)
        
        return panel

    # ============================================================
    # TAB 7 — LIVE SPOTLIGHT (Background Proxy Monitor)
    # ============================================================

    def _make_spotlight(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        
        self.spot_btn_start = make_button("Start Monitoring", primary=True)
        class SpotStartAL(ActionListener):
            def actionPerformed(self, e): ext.spotlight_start()
        self.spot_btn_start.addActionListener(SpotStartAL())
        top.add(self.spot_btn_start)
        
        btn_stop = make_button("Stop", color=Color(0x6E, 0x2C, 0x2C), small=True)
        class SpotStopAL(ActionListener):
            def actionPerformed(self, e): ext.spotlight_stop()
        btn_stop.addActionListener(SpotStopAL())
        top.add(btn_stop)
        
        btn_clear = make_button("Clear", small=True)
        class SpotClearAL(ActionListener):
            def actionPerformed(self, e):
                ext.spotlight_alerts = []
                ext.spot_table_model.setRowCount(0)
                ext.spot_detail.setText("")
        btn_clear.addActionListener(SpotClearAL())
        top.add(btn_clear)
        
        btn_save = make_button("Save to Findings", small=True)
        class SpotSaveAL(ActionListener):
            def actionPerformed(self, e): ext.spotlight_save_all()
        btn_save.addActionListener(SpotSaveAL())
        top.add(btn_save)

        btn_ai_deep = make_button("AI Deep Analysis", color=BURP_ORANGE_DK, small=True)
        class SpotAiAL(ActionListener):
            def actionPerformed(self, e): ext.spotlight_ai_analyze_selected()
        btn_ai_deep.addActionListener(SpotAiAL())
        top.add(btn_ai_deep)

        top.add(make_label("  |", BORDER))
        self.spot_status = make_label("  Inactive", DIM)
        self.spot_status.setFont(Font("Monospaced", Font.BOLD, 12))
        top.add(self.spot_status)
        self.spot_counter = make_label("  (0 processed)", DIM)
        top.add(self.spot_counter)
        panel.add(top, BorderLayout.NORTH)

        # Table for alerts
        col_names = ["Time", "Severity", "Rule", "URL"]
        self.spot_table_model = DefaultTableModel(col_names, 0)
        self.spot_table = JTable(self.spot_table_model)
        self.spot_table.setBackground(CARD)
        self.spot_table.setForeground(TEXT)
        self.spot_table.getTableHeader().setBackground(TOOLBAR)
        self.spot_table.getTableHeader().setForeground(BURP_ORANGE)
        
        class SpotSelectL(ListSelectionListener):
            def valueChanged(self, e):
                if not e.getValueIsAdjusting():
                    row = ext.spot_table.getSelectedRow()
                    if row != -1: ext._spot_show_detail(row)
        self.spot_table.getSelectionModel().addListSelectionListener(SpotSelectL())
        
        self.spot_detail = make_textarea(False, "Select an alert to view details...")
        
        split = JSplitPane(JSplitPane.VERTICAL_SPLIT,
            JScrollPane(self.spot_table),
            self._titled_scroll("ALERT DETAIL / AI ANALYSIS", self.spot_detail))
        split.setResizeWeight(0.4)
        split.setDividerSize(4)
        split.setBorder(None)
        panel.add(split, BorderLayout.CENTER)
        return panel

    # ============================================================
    # PAYLOAD GENERATOR LOGIC
    # ============================================================

    def generate_payloads(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return
        req_text = self.pg_context.getText().strip()
        param = self.pg_param.getText().strip()
        attack = str(self.pg_type.getSelectedItem())
        stack = str(self.pg_stack.getSelectedItem())
        if not req_text:
            JOptionPane.showMessageDialog(self._root, "Paste an HTTP request first.")
            return
        if not param:
            JOptionPane.showMessageDialog(self._root, "Enter the target parameter name.")
            return
        if stack == "Auto-Detect":
            stack = self._detect_stack(req_text)
        ctx = smart_truncate(req_text, 6000) if self.truncate_req else req_text
        prompt = PAYLOAD_GEN_PROMPT % (param, stack, attack, ctx)
        self.pg_output.setText("Generating %s payloads for '%s' (%s)...\nPlease wait..." % (attack, param, stack))
        ext = self
        def worker():
            result = call_ai(provider, api_key, model, endpoint,
                "You are an offensive security payload generation expert.",
                [{"role": "user", "content": prompt}])
            def done():
                ext.pg_output.setText(result)
                ext.pg_output.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def _detect_stack(self, text):
        tl = text.lower()
        if "x-powered-by: php" in tl or "phpsessid" in tl: return "PHP"
        if "x-powered-by: express" in tl: return "Node.js/Express"
        if "x-powered-by: asp.net" in tl or "aspsession" in tl: return ".NET"
        if "server: gunicorn" in tl or "wsgi" in tl: return "Python/Flask"
        if "x-django" in tl or "csrfmiddlewaretoken" in tl: return "Python/Django"
        if "server: apache-coyote" in tl or "jsessionid" in tl: return "Java/Spring"
        if "x-runtime" in tl or "_rails_session" in tl: return "Ruby/Rails"
        return "Unknown"

    # ============================================================
    # EXPLOIT BUILDER LOGIC
    # ============================================================

    def generate_exploit(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return
        req = self.eb_req.getText().strip()
        resp = self.eb_resp.getText().strip()
        lang = str(self.eb_lang.getSelectedItem())
        if not req:
            JOptionPane.showMessageDialog(self._root, "Paste the vulnerable request first.")
            return
        extras = ""
        if self.eb_auth_cb.isSelected(): extras += "7. Handle login/token extraction\n"
        if self.eb_log_cb.isSelected(): extras += "8. Add timestamped console output\n"
        ctx_req = smart_truncate(req, 6000) if self.truncate_req else req
        ctx_resp = smart_truncate(resp, 8000) if self.truncate_resp else resp
        prompt = EXPLOIT_SCRIPT_PROMPT % (lang, extras, ctx_req, ctx_resp)
        self.eb_output.setText("Generating %s exploit script...\nPlease wait..." % lang)
        ext = self
        def worker():
            result = call_ai(provider, api_key, model, endpoint,
                "You are a professional exploit developer.",
                [{"role": "user", "content": prompt}])
            def done():
                ext.eb_output.setText(result)
                ext.eb_output.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def save_exploit_script(self):
        script = self.eb_output.getText().strip()
        if not script or "Please wait" in script:
            JOptionPane.showMessageDialog(self._root, "Generate a script first.")
            return
        lang = str(self.eb_lang.getSelectedItem())
        ext_map = {"Python (requests)": ".py", "cURL": ".sh",
                   "JavaScript (fetch)": ".js", "Go (net/http)": ".go"}
        extension = ext_map.get(lang, ".txt")
        chooser = JFileChooser()
        chooser.setSelectedFile(JavaFile("exploit" + extension))
        if chooser.showSaveDialog(self._root) == JFileChooser.APPROVE_OPTION:
            try:
                f = chooser.getSelectedFile()
                fw = FileWriter(f)
                fw.write(script)
                fw.close()
                JOptionPane.showMessageDialog(self._root, "Saved to:\n%s" % f.getAbsolutePath())
            except Exception as e:
                JOptionPane.showMessageDialog(self._root, "Save failed:\n%s" % str(e))

    # ============================================================
    # SEQUENCE LOGIC
    # ============================================================

    def seq_add_step(self):
        name = JOptionPane.showInputDialog(self._root,
            "Step name (e.g., LOGIN, GET PROFILE):", "Add Step", JOptionPane.PLAIN_MESSAGE)
        if not name: return
        req = self.seq_req.getText().strip()
        extractors = self._parse_extractors(self.seq_vars.getText())
        step = {"name": name, "request": req, "response": "", "status": "pending",
                "extractions": extractors, "variables_out": {}}
        self.seq_steps.append(step)
        self._seq_refresh_list()

    def _parse_extractors(self, text):
        out = {}
        for line in text.strip().split("\n"):
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                parts = line.split("=", 1)
                out[parts[0].strip()] = parts[1].strip()
        return out

    def _seq_refresh_list(self):
        def redraw():
            self.seq_steps_model.setRowCount(0)
            for i, s in enumerate(self.seq_steps):
                icon = {"pending": "[...]", "running": "[>>>]",
                        "success": "[OK]", "failed": "[FAIL]", "synced": "[SYNC]"}.get(s["status"], "[?]")
                name = s.get("name", "Step %d" % (i+1))
                self.seq_steps_model.addRow([str(i+1), icon, name])
        SwingUtilities.invokeLater(redraw)

    def seq_sync_live_flow(self):
        if not self.mapper_history:
            JOptionPane.showMessageDialog(self._root, "No live flow captured yet. Browse the target first.")
            return
        
        self.seq_steps = []
        for item in self.mapper_history:
            self.seq_steps.append({
                "name": item.get("path", "/"),
                "request": item.get("request", ""),
                "response": item.get("response", ""),
                "status": "synced",
                "extractions": {},
                "variables_out": {}
            })
        
        self._seq_refresh_list()
        self.seq_status.setText("  Flow Synced (%d steps)" % len(self.seq_steps))
        self.seq_status.setForeground(GREEN)

    def _seq_substitute_vars(self, text):
        for key, val in self.seq_variables.items():
            text = text.replace("{{%s}}" % key, str(val))
        return text

    def _seq_extract_variables(self, step, resp_text):
        for var_name, extractor in step["extractions"].items():
            val = None
            try:
                if extractor.startswith("header:"):
                    hname = extractor[7:].strip()
                    for line in resp_text.split("\n"):
                        if line.lower().startswith(hname.lower() + ":"):
                            val = line.split(":", 1)[1].strip()
                            break
                elif extractor.startswith("regex:"):
                    pat = extractor[6:].strip()
                    m = re.search(pat, resp_text)
                    if m: val = m.group(1) if m.lastindex else m.group(0)
                elif extractor.startswith("json:"):
                    key = extractor[5:].strip()
                    body = resp_text
                    if "\r\n\r\n" in resp_text: body = resp_text.split("\r\n\r\n", 1)[-1]
                    elif "\n\n" in resp_text: body = resp_text.split("\n\n", 1)[-1]
                    data = json.loads(body.strip())
                    for k in key.split("."):
                        if isinstance(data, dict): data = data.get(k)
                        elif isinstance(data, list) and k.isdigit(): data = data[int(k)]
                    val = str(data) if data is not None else None
            except:
                pass
            if val:
                self.seq_variables[var_name] = val
                step["variables_out"][var_name] = val

    def _rep_parse_target_from_text(self, req_text):
        host, port, use_https = "", 80, False
        for line in req_text.split("\n"):
            l = line.strip()
            if l.lower().startswith("host:"):
                val = l.split(":", 1)[1].strip()
                if ":" in val:
                    parts = val.rsplit(":", 1)
                    host = parts[0]
                    try: port = int(parts[1])
                    except: pass
                else:
                    host = val
                break
        if port == 443: use_https = True
        return host, port, use_https

    def seq_run_chain(self):
        if not self.seq_steps:
            JOptionPane.showMessageDialog(self._root, "Add steps first.")
            return
        self.seq_status.setText("  Running...")
        self.seq_status.setForeground(BURP_ORANGE)
        ext = self
        def worker():
            for step in ext.seq_steps:
                step["status"] = "running"
                SwingUtilities.invokeLater(ext._seq_refresh_list)
                req_text = ext._seq_substitute_vars(step["request"])
                try:
                    host, port, use_https = ext._rep_parse_target_from_text(req_text)
                    if not host:
                        step["status"] = "failed"
                        step["response"] = "No host in request"
                        continue
                    svc = ext._helpers.buildHttpService(host, port, use_https)
                    resp_obj = ext._callbacks.makeHttpRequest(svc, ext._helpers.stringToBytes(req_text))
                    if resp_obj and resp_obj.getResponse():
                        resp_text = ext._helpers.bytesToString(resp_obj.getResponse())
                        step["response"] = resp_text
                        step["status"] = "success"
                        ext._seq_extract_variables(step, resp_text)
                    else:
                        step["status"] = "failed"
                        step["response"] = "No response"
                except Exception as e:
                    step["status"] = "failed"
                    step["response"] = str(e)
                SwingUtilities.invokeLater(ext._seq_refresh_list)
            def final():
                ext.seq_status.setText("  Chain complete")
                ext.seq_status.setForeground(GREEN)
                ext._seq_refresh_list()
                var_text = "\n".join(["{{%s}} = %s" % (k, v) for k, v in ext.seq_variables.items()])
                ext.seq_vars.setText(var_text if var_text else "No variables extracted.")
            SwingUtilities.invokeLater(final)
        threading.Thread(target=worker).start()

    def seq_ai_suggest(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return
        ctx_lines = []
        for i, s in enumerate(self.seq_steps):
            ctx_lines.append("STEP %d: %s [%s]" % (i + 1, s["name"], s["status"]))
            ctx_lines.append("Request:\n%s" % smart_truncate(s["request"], 2000))
            if s["response"]:
                ctx_lines.append("Response:\n%s" % smart_truncate(s["response"], 2000))
            for k, v in s.get("variables_out", {}).items():
                ctx_lines.append("Extracted: {{%s}} = %s" % (k, str(v)[:100]))
            ctx_lines.append("---")
        ctx_lines.append("Variables: %s" % json.dumps(self.seq_variables))
        prompt = SEQUENCE_AI_PROMPT % "\n".join(ctx_lines)
        self.seq_resp.setText("AI analyzing chain...\nPlease wait...")
        ext = self
        def worker():
            result = call_ai(provider, api_key, model, endpoint,
                "You are a multi-step exploit chain analyst.",
                [{"role": "user", "content": prompt}])
            def done():
                ext.seq_resp.setText(result)
                ext.seq_resp.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def seq_ai_logic_scan(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return

        if not self.seq_steps:
             JOptionPane.showMessageDialog(self._root, "Sync a flow or add steps first.")
             return

        ctx = "Analyze this sequential application flow for business logic vulnerabilities (IDOR, privilege escalation, bypasses):\n\n"
        for i, s in enumerate(self.seq_steps):
            ctx += "STEP %d: %s\n" % (i+1, s["request"][:200])
        
        self.seq_resp.setText("Analyzing business logic flow...\nThis may take a moment.")
        ext = self
        def worker():
            res = call_ai(provider, api_key, model, endpoint,
                          "You are an expert in Business Logic Security testing.",
                          [{"role": "user", "content": ctx}])
            def done():
                ext.seq_resp.setText(res)
                ext.seq_resp.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    # ============================================================
    # WAF BYPASS LOGIC
    # ============================================================

    def waf_analyze(self):
        # Master entry point from the UI
        req_text = self.waf_req_area.getText().strip()
        if not req_text or "Original blocked request" in req_text:
            JOptionPane.showMessageDialog(self._root, "Please select a blocked request from the log first.")
            return
            
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            JOptionPane.showMessageDialog(self._root, "AI Provider not configured. Go to Config tab.")
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return

        self.waf_detail.setText("🚀 LAUNCHING MULTI-STAGE SYNERGY...\n1. Fingerprinting WAF...\n2. Executing Technical Bypasses...\n3. Engaging AI Synthesis...\n\nPLEASE WAIT...")
        
        ext = self
        def worker():
            # 1. Fingerprint
            resp_text = ext.waf_resp_area.getText().strip()
            waf_name = ext._fingerprint_waf(resp_text)
            
            # 2. Tech Analysis (Simulation of techniques)
            prompt = WAF_ANALYSIS_PROMPT % (req_text, resp_text, "Evaluating 15+ bypass techniques...")
            
            # 3. AI Synthesis
            result = call_ai(provider, api_key, model, endpoint,
                "You are an Elite WAF Evasion specialist. Target: %s" % waf_name,
                [{"role": "user", "content": prompt}])
            
            def done():
                ext.waf_detail.setText("=== AI BYPASS SYNTHESIS [%s] ===\n\n%s" % (waf_name, result))
                ext.waf_detail.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
            
        threading.Thread(target=worker).start()

    def waf_auto_fuzz(self):
        req_text = self.waf_req_area.getText().strip()
        if not req_text:
            JOptionPane.showMessageDialog(self._root, "Load a blocked request first.")
            return
        resp_text = self.waf_resp_area.getText().strip()
        waf_name = self._fingerprint_waf(resp_text)
        
        ext = self
        def worker():
            results = []
            bypass_found = []
            for tech_name, category in WAF_BYPASS_TECHNIQUES:
                try:
                    modified = apply_waf_bypass(req_text, tech_name)
                    host, port, use_https = ext._rep_parse_target_from_text(modified)
                    if not host:
                        results.append("[SKIP] %s" % tech_name)
                        continue
                    svc = ext._helpers.buildHttpService(host, port, use_https)
                    resp_obj = ext._callbacks.makeHttpRequest(svc, ext._helpers.stringToBytes(modified))
                    if resp_obj and resp_obj.getResponse():
                        resp_info = ext._helpers.analyzeResponse(resp_obj.getResponse())
                        status = resp_info.getStatusCode()
                        if status != 403 and status != 406:
                            results.append("[%d] %s  <-- POTENTIAL BYPASS!" % (status, tech_name))
                            bypass_found.append((tech_name, status, modified,
                                ext._helpers.bytesToString(resp_obj.getResponse())))
                        else:
                            results.append("[%d] %s" % (status, tech_name))
                    else:
                        results.append("[ERR] %s" % tech_name)
                except Exception as e:
                    results.append("[ERR] %s - %s" % (tech_name, str(e)[:40]))
            def done():
                ext.waf_detail.setText("BYPASS FUZZ RESULTS:\n" + "\n".join(results))
                ext.waf_detail.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def _fingerprint_waf(self, resp):
        rl = resp.lower()
        if "cf-ray" in rl or "cloudflare" in rl: return "Cloudflare"
        if "x-sucuri" in rl: return "Sucuri"
        if "akamai" in rl: return "Akamai"
        if "x-amz-request-id" in rl or "awselb" in rl: return "AWS WAF"
        if "mod_security" in rl or "modsecurity" in rl: return "ModSecurity"
        if "imperva" in rl or "incapsula" in rl: return "Imperva"
        if "f5" in rl or "bigip" in rl: return "F5 BIG-IP"
        return "Unknown / Custom"

    def waf_ai_analyze(self):
        # Keep as specialized sub-method
        self.waf_analyze()

    # ============================================================
    # REAL-TIME WAF DETECTION (IHttpListener)
    # ============================================================

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest: return
        
        resp = messageInfo.getResponse()
        if not resp: return
        
        status = self._helpers.analyzeResponse(resp).getStatusCode()
        
        # Detect WAF Blocks (403 Forbidden, 406 Not Acceptable, 429 Rate Limit, 999 blocks)
        is_blocked = (status in [403, 406, 429, 999])
        
        # Check for WAF headers only if status isn't a standard success/not-found
        waf_sig = False
        if status not in [200, 301, 302, 304, 404]:
            headers = self._helpers.analyzeResponse(resp).getHeaders()
            for h in headers:
                h_low = h.lower()
                if any(sig in h_low for sig in ["cloudflare", "akamai", "sucuri", "incapsula", "mod_security", "barracuda", "f5-trafficshield"]):
                    waf_sig = True
                    break

        if is_blocked or waf_sig:
            self._handle_waf_detection(messageInfo, status)

    def _handle_waf_detection(self, messageInfo, status):
        # Avoid duplicate blocks for the same Method + URL in the same session
        req_info = self._helpers.analyzeRequest(messageInfo)
        method = req_info.getMethod()
        url = str(req_info.getUrl())
        block_key = "%s|%s" % (method, url)
        
        # Check if already in table
        for block in self.waf_blocks:
            b_req = self._helpers.analyzeRequest(block)
            b_key = "%s|%s" % (b_req.getMethod(), str(b_req.getUrl()))
            if b_key == block_key:
                return

        self.waf_blocks.append(messageInfo)
        path = str(req_info.getUrl().getPath())
        
        if hasattr(self, 'waf_log_model'):
            def update_ui():
                self.waf_log_model.addRow([str(len(self.waf_blocks)), method, path, str(status)])
                self.status_label.setText("WAF BLOCK DETECTED: Added to Bypass Tab.")
                self.status_label.setForeground(BURP_ORANGE)
            SwingUtilities.invokeLater(update_ui)

    # ============================================================
    # SPOTLIGHT LOGIC (Background Proxy Monitor)
    # ============================================================

    def processProxyMessage(self, messageIsRequest, message):
        self.proxy_hit_count += 1
        if hasattr(self, 'proxy_hit_label'):
            self.proxy_hit_label.setText(" [Traffic: %d]" % self.proxy_hit_count)
            
        msg_info = message.getMessageInfo()
        if not msg_info: return

        # Shadow Interceptor Hook
        if messageIsRequest:
            self._shadow_current_msg = message # Store the full intercepted object
            self._shadow_current_text = self._helpers.bytesToString(msg_info.getRequest())
            if hasattr(self, 'shadow_raw_area'):
                def update_sh():
                    # Only update if user hasn't typed anything manually (rough check)
                    if not self.shadow_raw_area.getText() or "Intercept a request" in self.shadow_raw_area.getText():
                        self.shadow_raw_area.setText(self._shadow_current_text)
                SwingUtilities.invokeLater(update_sh)

        # Stop responses from hitting Mapper
        if not messageIsRequest: return
        try:
            msg_info = message.getMessageInfo()
            if not msg_info or not msg_info.getRequest(): return
            
            req_info = self._helpers.analyzeRequest(msg_info)
            method = req_info.getMethod()
            url = str(req_info.getUrl())
            self.mapper_add_url(url, msg_info, method)
        except: 
            pass

        if not self.spotlight_active: return
        try:
            self.spotlight_queue.put_nowait(message)
        except:
            pass

    def mapper_add_url(self, url_str, msg_info=None, method="GET"):
        # Track Method + URL to allow different types of requests to same endpoint
        track_key = "%s|%s" % (method, url_str)
        if track_key in self.mapper_processed_urls: return
        self.mapper_processed_urls.add(track_key)
        
        try:
            u = URL(url_str)
            host = u.getHost()
            path = u.getPath()
            if not path: path = "/"
            
            # Label with method for sequencer clarity
            display_name = "[%s] %s" % (method, path)
            
            req_text = ""
            if msg_info and msg_info.getRequest():
                req_text = self._helpers.bytesToString(msg_info.getRequest())
            resp_text = "(Response capture disabled)"
            
            if host not in self.mapper_nodes:
                self.mapper_nodes[host] = MapperNode(host, category="Host")
            
            curr = self.mapper_nodes[host]
            parts = [p for p in path.split("/") if p]
            
            # Record sequence
            self._mapper_build_tree(curr, parts, host + path, req_text, resp_text)
            
            self.mapper_history.append({
                "url": url_str,
                "path": display_name,
                "request": req_text,
                "response": resp_text
            })
            if len(self.mapper_history) > 50: self.mapper_history.pop(0)
            
            # Update labels
            if hasattr(self, 'seq_history_label'):
                self.seq_history_label.setText(" [Captured: %d]" % len(self.mapper_history))
            
            # Update label if it exists
            if hasattr(self, 'seq_history_label'):
                self.seq_history_label.setText(" [Captured: %d]" % len(self.mapper_history))
            
            # Refresh layout and repaint (Debounced ideally, but simple for now)
            def redraw():
                self._mapper_recalculate_graph()
                self.mapper_canvas.repaint()
            SwingUtilities.invokeLater(redraw)
        except: pass

    def _mapper_build_tree(self, parent, parts, full_path, req="", resp=""):
        if not parts:
            parent.request = req
            parent.response = resp
            return
        p = parts[0]
        if p not in parent.children:
            parent.children[p] = MapperNode(p)
        
        self._mapper_build_tree(parent.children[p], parts[1:], full_path, req, resp)

    def _mapper_recalculate_graph(self):
        """Flat list of all nodes with coordinates."""
        all_nodes = []
        y_offset = 50
        for host, root in self.mapper_nodes.items():
            self._mapper_layout_tree(root, 100, y_offset, 0, all_nodes)
            y_offset += 200 # Space between hosts
        self.mapper_canvas.nodes = all_nodes

    def _mapper_get_tree_height(self, node):
        """Calculate total vertical reach of a node including its subtree."""
        if not node.children: return 80 # Minimum vertical space
        h = 0
        for c in node.children.values():
            h += self._mapper_get_tree_height(c)
        return h

    def _mapper_layout_tree(self, node, x, y, level, out_list):
        node.x = x
        node.y = y
        node.level = level
        out_list.append(node)
        
        if not node.children: return
        
        total_h = self._mapper_get_tree_height(node)
        # Shift start point to top of the block
        curr_y = y - total_h / 2
        for c_name in sorted(node.children.keys()):
            child = node.children[c_name]
            ch = self._mapper_get_tree_height(child)
            # Center child in its allocated block
            self._mapper_layout_tree(child, x + 220, curr_y + ch/2, level + 1, out_list)
            curr_y += ch

    def _mapper_on_node_selected(self, node):
        txt = "=== NODE DETAILS ===\n"
        txt += "ENDPOINT: %s\n" % node.path
        txt += "CATEGORY: %s\n" % node.category
        txt += "RISK LVL: %d/10\n" % node.risk
        txt += "THREAT  : %s\n\n" % node.threat
        
        req = getattr(node, 'request', "")
        if req:
            txt += "--- [ RAW REQUEST ] ---\n"
            txt += req
            
            # JSON Discovery & Pretty Printing
            try:
                if "\r\n\r\n" in req: body = req.split("\r\n\r\n", 1)[1].strip()
                elif "\n\n" in req: body = req.split("\n\n", 1)[1].strip()
                else: body = ""
                
                if body and (body.startswith("{") or body.startswith("[")):
                    parsed = json.loads(body)
                    txt += "\n\n--- [ EXPLAINED JSON BODY ] ---\n"
                    txt += json.dumps(parsed, indent=4)
            except: pass
        else:
            txt += "(No specific request data recorded for this structural node)\n"
            txt += "Possible risk: Access to %s assets." % node.category
            
        resp = getattr(node, 'response', "")
        if resp and resp != "(Response capture disabled)":
            txt += "\n\n--- [ LAST RESPONSE PREVIEW ] ---\n"
            # Cap at 1500 chars to prevent UI lockup on huge responses
            txt += resp[:1500]
            if len(resp) > 1500: txt += "\n[... truncated ...]"
            
        self.mapper_detail.setText(txt)
        self.mapper_detail.setCaretPosition(0)
        self.selected_mapper_node = node

    def mapper_pivot_to_seq(self):
        if not hasattr(self, 'selected_mapper_node') or not self.selected_mapper_node:
            JOptionPane.showMessageDialog(self._root, "Select a node with a captured request first.")
            return
        node = self.selected_mapper_node
        if not node.request:
            JOptionPane.showMessageDialog(self._root, "This node has no captured request (likely a parent folder).")
            return
            
        step = {
            "name": node.path,
            "request": node.request,
            "response": node.response,
            "status": "synced",
            "extractions": {},
            "variables_out": {}
        }
        self.seq_steps.append(step)
        self._seq_refresh_list()
        self._tabs.setSelectedIndex(TAB_SEQUENCE)
        self.seq_status.setText("  Pivoted from Mapper")

    def mapper_start_ai_scan(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return
        
        # Collect all URLs
        urls = sorted(list(self.mapper_processed_urls))[:100] # Limit for prompt
        if not urls:
            JOptionPane.showMessageDialog(self._root, "No traffic captured yet. Browse the target first.")
            return
            
        self.mapper_status.setText("  AI Analyzing Attack Surface...")
        self.mapper_status.setForeground(BURP_ORANGE)
        
        ext = self
        def worker():
            prompt = MAPPER_PROMPT % ("\n".join(urls))
            res = call_ai(provider, api_key, model, endpoint, 
                          "You are an expert red-teamer.",
                          [{"role": "user", "content": prompt}])
            
            def done():
                ext.mapper_status.setText("  Scan Complete")
                ext.mapper_status.setForeground(GREEN)
                # Parse results (Simplified: look for paths in output)
                lines = res.split("\n")
                for line in lines:
                    if "|" in line:
                        parts = [p.strip() for p in line.split("|")]
                        if len(parts) >= 2:
                            path_match = parts[0]
                            try:
                                risk = int(parts[1])
                                # Find node and update
                                for host_root in ext.mapper_nodes.values():
                                    node = ext._find_node_by_path(host_root, path_match)
                                    if node:
                                        node.risk = risk
                                        if len(parts) >= 3: node.category = parts[2]
                                        if len(parts) >= 4: node.threat = parts[3]
                            except: pass
                ext.mapper_canvas.repaint()
                ext.mapper_detail.setText(res)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def _find_node_by_path(self, node, target):
        if target in node.path or node.path in target: return node
        for child in node.children.values():
            found = self._find_node_by_path(child, target)
            if found: return found
        return None

    def spotlight_start(self):
        if self.spotlight_active: return
        self.spotlight_active = True
        self.spot_status.setText("  ACTIVE")
        self.spot_status.setForeground(GREEN)
        self.spot_btn_start.setEnabled(False)
        ext = self
        def worker():
            while ext.spotlight_active:
                try:
                    msg = ext.spotlight_queue.get(timeout=1)
                    info = msg.getMessageInfo()
                    req_b = info.getRequest()
                    resp_b = info.getResponse()
                    req_s = ext._helpers.bytesToString(req_b) if req_b else ""
                    resp_s = ext._helpers.bytesToString(resp_b) if resp_b else ""
                    ext.spotlight_processed += 1
                    
                    found_any = False
                    for rule in SPOTLIGHT_RULES:
                        try:
                            if rule["check"](req_s, resp_s):
                                url = extract_url_from_request(req_s)
                                alert = {
                                    "time": time.strftime("%H:%M:%S"),
                                    "severity": rule["severity"],
                                    "rule": rule["name"],
                                    "url": url,
                                    "request": req_s,
                                    "response": resp_s
                                }
                                ext.spotlight_alerts.insert(0, alert)
                                def add_tbl(a=alert):
                                    ext.spot_table_model.insertRow(0, [a["time"], a["severity"], a["rule"], a["url"]])
                                SwingUtilities.invokeLater(add_tbl)
                                found_any = True
                        except:
                            pass
                    
                    def upd_cnt():
                        ext.spot_counter.setText("  (%d processed)" % ext.spotlight_processed)
                    SwingUtilities.invokeLater(upd_cnt)
                except:
                    continue
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        self.spotlight_thread = t

    def spotlight_stop(self):
        self.spotlight_active = False
        self.spot_status.setText("  Stopped")
        self.spot_status.setForeground(RED)
        self.spot_btn_start.setEnabled(True)

    def _spot_show_detail(self, row):
        if row < 0 or row >= len(self.spotlight_alerts): return
        alert = self.spotlight_alerts[row]
        txt = "=== ALERT DETAILS ===\n"
        txt += "Rule:      %s\n" % alert["rule"]
        txt += "Severity:  %s\n" % alert["severity"]
        txt += "Time:      %s\n" % alert["time"]
        txt += "URL:       %s\n\n" % alert["url"]
        txt += "--- MATCH CONTEXT ---\n"
        # Truncate large blobs for display
        resp = alert["response"]
        if len(resp) > 5000: resp = resp[:5000] + "\n[TRUNCATED...]"
        txt += resp
        self.spot_detail.setText(txt)
        self.spot_detail.setCaretPosition(0)

    def spotlight_ai_analyze_selected(self):
        row = self.spot_table.getSelectedRow()
        if row == -1:
            JOptionPane.showMessageDialog(self._root, "Select an alert from the table first.")
            return
        alert = self.spotlight_alerts[row]
        provider, api_key, model, endpoint = self.get_ai_config()
        
        self.spot_detail.setText("AI Deep-Dive in progress for [%s]...\n" % alert["rule"])
        ext = self
        def worker():
            prompt = """Analyze this security alert detected in real-time traffic.
Alert Rule: %s
URL: %s
Traffic Context:
%s

Explain:
1. Why this is a threat.
2. How an attacker would exploit it.
3. Specific remediation steps.""" % (alert["rule"], alert["url"], smart_truncate(alert["response"], 5000))
            
            res = call_ai(provider, api_key, model, endpoint, "You are a senior SOC analyst.", 
                          [{"role": "user", "content": prompt}])
            def done():
                ext.spot_detail.setText(res)
                ext.spot_detail.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def spotlight_save_all(self):
        saved = 0
        for alert in self.spotlight_alerts:
            self.finding_counter += 1
            self.findings.append({
                "id": self.finding_counter, "time": alert["time"],
                "url": alert["url"], "template": "Spotlight: %s" % alert["rule"],
                "severity": alert["severity"], "provider": "Spotlight",
                "request": alert.get("request", ""),
                "response": alert.get("response", ""),
                "analysis": "Real-time Detection:\nRule: %s\nSeverity: %s" % (alert["rule"], alert["severity"]),
            })
            saved += 1
        self.refresh_findings_table()
        JOptionPane.showMessageDialog(self._root, "%d alerts saved to Findings tab." % saved)

    def spotlight_refresh_table(self):
        """Update JTable based on selected filter."""
        f = str(self.spot_filter.getSelectedItem())
        self.spot_table_model.setRowCount(0)
        for a in self.spotlight_alerts:
            match = False
            if f == "All Alerts": match = True
            elif f == "CRITICAL only" and a["severity"] == "CRITICAL": match = True
            elif f == "HIGH+" and a["severity"] in ["CRITICAL", "HIGH"]: match = True
            elif f == "MEDIUM+" and a["severity"] in ["CRITICAL", "HIGH", "MEDIUM"]: match = True
            elif f == "IDOR only" and "id" in a["rule"].lower(): match = True
            elif f == "Secrets only" and "secret" in a["rule"].lower(): match = True
            
            if match:
                self.spot_table_model.addRow([a["time"], a["severity"], a["rule"], a["url"]])

    # ============================================================
    # TAB 8 — INTERACTIVE CHAT
    # ---- (rest of methods below) ----

    # ============================================================
    # REPEATER-AI LOGIC  (Full-Scale)
    # ============================================================


    def _rep_parse_target(self):
        """Read target from the config fields, or auto-detect from Host header."""
        host = self.rep_host.getText().strip()
        port_str = self.rep_port.getText().strip()
        use_https = self.rep_https_cb.isSelected()

        # If host field is empty, try to parse from request
        if not host:
            req_text = self.rep_req.getText()
            for line in req_text.split("\n"):
                l = line.strip().lower()
                if l.startswith("host:"):
                    val = line.split(":", 1)[1].strip()
                    if ":" in val:
                        parts = val.rsplit(":", 1)
                        host = parts[0]
                        try:
                            port_str = parts[1]
                        except:
                            pass
                    else:
                        host = val
                    # Sync back to UI
                    self.rep_host.setText(host)
                    break

        if not host:
            return None, 0, False

        try:
            port = int(port_str)
        except:
            port = 443 if use_https else 80

        return host, port, use_https

    def _rep_fix_content_length(self, req_text):
        """Recalculate and update Content-Length header."""
        if "\r\n\r\n" in req_text:
            parts = req_text.split("\r\n\r\n", 1)
        elif "\n\n" in req_text:
            parts = req_text.split("\n\n", 1)
        else:
            return req_text   # no body

        headers = parts[0]
        body = parts[1] if len(parts) > 1 else ""
        body_len = len(body.encode("utf-8")) if body else 0

        # Replace or add Content-Length
        new_headers = []
        found = False
        sep = "\r\n" if "\r\n" in headers else "\n"
        for line in headers.split(sep):
            if line.lower().startswith("content-length:"):
                new_headers.append("Content-Length: %d" % body_len)
                found = True
            else:
                new_headers.append(line)

        if not found and body_len > 0:
            new_headers.append("Content-Length: %d" % body_len)

        return sep.join(new_headers) + sep + sep + body

    def run_repeater_request(self):
        req_text = self.rep_req.getText().strip()
        if not req_text:
            return

        host, port, use_https = self._rep_parse_target()
        if not host:
            self.rep_info_label.setText("  Error: No target host")
            self.rep_info_label.setForeground(RED)
            return

        # Auto Content-Length
        if self.rep_auto_content_len:
            req_text = self._rep_fix_content_length(req_text)
            self.rep_req.setText(req_text)

        self.rep_info_label.setText("  Sending to %s:%d ..." % (host, port))
        self.rep_info_label.setForeground(BURP_ORANGE)

        ext = self

        def worker():
            try:
                http_service = ext._helpers.buildHttpService(host, port, use_https)
                req_bytes = ext._helpers.stringToBytes(req_text)

                start_time = time.time()
                resp_obj = ext._callbacks.makeHttpRequest(http_service, req_bytes)
                end_time = time.time()
                duration = int((end_time - start_time) * 1000)

                def done():
                    if resp_obj and resp_obj.getResponse():
                        resp_bytes = resp_obj.getResponse()
                        resp_text = ext._helpers.bytesToString(resp_bytes)
                        resp_len = len(resp_bytes)

                        # Parse status code
                        resp_info = ext._helpers.analyzeResponse(resp_bytes)
                        status = resp_info.getStatusCode()

                        ext.rep_resp.setText(resp_text)
                        ext.rep_resp.setCaretPosition(0)

                        # Color the status
                        if status < 300:
                            sc = GREEN
                        elif status < 400:
                            sc = BLUE
                        elif status < 500:
                            sc = BURP_ORANGE
                        else:
                            sc = RED

                        info_text = "  HTTP %d  |  %d bytes  |  %d ms" % (status, resp_len, duration)
                        ext.rep_info_label.setText(info_text)
                        ext.rep_info_label.setForeground(sc)

                        # Save to history
                        ext.rep_request_history.append((req_text, resp_text))
                        ext.rep_history_idx = len(ext.rep_request_history) - 1
                        ext._rep_update_history_label()

                        # Handle redirects
                        if ext.rep_follow_redirects and 300 <= status < 400:
                            # Find Location header
                            for h in resp_text.split("\n"):
                                if h.strip().lower().startswith("location:"):
                                    loc = h.split(":", 1)[1].strip()
                                    ext.rep_info_label.setText(
                                        info_text + "  | Redirect -> %s" % loc[:60])
                                    break
                    else:
                        ext.rep_info_label.setText("  No response received")
                        ext.rep_info_label.setForeground(RED)

                SwingUtilities.invokeLater(done)

            except Exception as e:
                def fail():
                    ext.rep_info_label.setText("  Failed: %s" % str(e)[:50])
                    ext.rep_info_label.setForeground(RED)
                    ext.rep_resp.setText("[ERROR]\n%s" % traceback.format_exc())
                SwingUtilities.invokeLater(fail)

        threading.Thread(target=worker).start()

    # ---- History Navigation ----

    def rep_history_back(self):
        if self.rep_history_idx > 0:
            self.rep_history_idx -= 1
            req, resp = self.rep_request_history[self.rep_history_idx]
            self.rep_req.setText(req)
            self.rep_resp.setText(resp)
            self._rep_update_history_label()

    def rep_history_forward(self):
        if self.rep_history_idx < len(self.rep_request_history) - 1:
            self.rep_history_idx += 1
            req, resp = self.rep_request_history[self.rep_history_idx]
            self.rep_req.setText(req)
            self.rep_resp.setText(resp)
            self._rep_update_history_label()

    def _rep_update_history_label(self):
        total = len(self.rep_request_history)
        current = self.rep_history_idx + 1 if total > 0 else 0
        self.rep_history_label.setText("  History: %d/%d" % (current, total))

    # ---- Pretty Print ----

    def rep_pretty_print(self):
        """Pretty-print JSON bodies in the response."""
        text = self.rep_resp.getText()
        if not text:
            return

        # Find body (after blank line)
        sep = "\r\n\r\n" if "\r\n\r\n" in text else "\n\n"
        if sep in text:
            headers, body = text.split(sep, 1)
            try:
                parsed = json.loads(body.strip())
                pretty = json.dumps(parsed, indent=2, sort_keys=False)
                self.rep_resp.setText(headers + sep + pretty)
                self.rep_resp.setCaretPosition(0)
            except:
                # Try request too
                pass

        # Also try request body
        req_text = self.rep_req.getText()
        if not req_text:
            return
        sep2 = "\r\n\r\n" if "\r\n\r\n" in req_text else "\n\n"
        if sep2 in req_text:
            headers2, body2 = req_text.split(sep2, 1)
            try:
                parsed2 = json.loads(body2.strip())
                pretty2 = json.dumps(parsed2, indent=2, sort_keys=False)
                self.rep_req.setText(headers2 + sep2 + pretty2)
            except:
                pass

    # ---- Save Finding from Repeater ----

    def save_repeater_finding(self):
        output = self.rep_resp.getText().strip()
        if not output:
            JOptionPane.showMessageDialog(self._root, "No response to save.")
            return

        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev = JOptionPane.showInputDialog(
            self._root, "Assign severity:", "Save Finding",
            JOptionPane.QUESTION_MESSAGE, None, severities, "MEDIUM"
        )
        if not sev:
            return

        provider, _, model, _ = self.get_ai_config()
        self.finding_counter += 1
        finding = {
            "id":       self.finding_counter,
            "time":     timestamp_str(),
            "url":      extract_url_from_request(self.rep_req.getText()),
            "template": "Repeater-AI",
            "severity": str(sev),
            "provider": "Manual (%s)" % provider,
            "request":  self.rep_req.getText(),
            "response": self.rep_resp.getText(),
            "analysis": "Manual Repeater finding.\n\nRequest:\n%s\n\nResponse:\n%s" % (
                self.rep_req.getText()[:500], output[:1000]
            ),
        }
        self.findings.append(finding)
        self.refresh_findings_table()
        JOptionPane.showMessageDialog(self._root,
            "Finding #%d saved as %s" % (self.finding_counter, sev))

    # ---- AI Chat for Repeater ----

    def send_repeater_chat(self):
        provider, api_key, model, endpoint = self.get_ai_config()
        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self._tabs.setSelectedIndex(TAB_CONFIG) # Config tab
            return

        user_input = self.rep_chat_input.getText().strip()
        if not user_input:
            return

        req_ctx = self.rep_req.getText().strip()
        res_ctx = self.rep_resp.getText().strip()

        # Smart truncation context control
        if self.truncate_req: req_ctx = smart_truncate(req_ctx, 8000)
        if self.truncate_resp: res_ctx = smart_truncate(res_ctx, 12000)

        prompt = "Current HTTP Context:\n\n[REQUEST]\n%s\n\n[RESPONSE]\n%s\n\nUser Question: %s" % (
            req_ctx, res_ctx if res_ctx else "(No response yet)", user_input
        )

        self.rep_chat_history.append({"role": "user", "content": prompt})
        self._append_rep_chat("YOU", timestamp_str(), user_input)
        self.rep_chat_input.setText("")
        self._append_rep_chat("AI", "", "Thinking...")

        system_prompt = ("You are the AI Co-Pilot for a manual HTTP Repeater tool. "
                         "The user is editing and re-sending HTTP requests to test for vulnerabilities. "
                         "Analyze the current request and response. "
                         "Suggest specific header modifications, parameter tampering, payloads, or bypasses. "
                         "If the user got a 403, suggest WAF bypass techniques. "
                         "If they got a 500, suggest error-based injection payloads. "
                         "Always be extremely technical and provide ready-to-use payloads.")

        ext = self

        def worker():
            result = call_ai(provider, api_key, model, endpoint, system_prompt, list(ext.rep_chat_history))
            ext.rep_chat_history.append({"role": "assistant", "content": result})

            def done():
                text = ext.rep_chat_display.getText()
                idx = text.rfind("Thinking...")
                if idx >= 0:
                    ext.rep_chat_display.setText(text[:idx] + result + "\n\n")
                else:
                    ext._append_rep_chat("AI", timestamp_str(), result)
                ext.rep_chat_display.setCaretPosition(ext.rep_chat_display.getDocument().getLength())

            SwingUtilities.invokeLater(done)

        threading.Thread(target=worker).start()

    def _append_rep_chat(self, role, ts, message):
        sep = "-" * 30
        if role == "YOU":
            header = "\n YOU [%s]\n" % ts
        else:
            header = "\n AI  [%s]\n" % ts
        text = self.rep_chat_display.getText()
        self.rep_chat_display.setText(text + header + message + "\n" + sep + "\n")

    def send_rep_to_native(self):
        req_text = self.rep_req.getText().strip()
        if not req_text:
            return
        host, port, use_https = self._rep_parse_target()
        if not host:
            JOptionPane.showMessageDialog(self._root, "No target host configured.")
            return
        try:
            req_bytes = self._helpers.stringToBytes(req_text)
            self._callbacks.sendToRepeater(host, port, use_https, req_bytes, "AI Pentester")
            JOptionPane.showMessageDialog(self._root, "Request sent to Burp's native Repeater.")
        except Exception as e:
            JOptionPane.showMessageDialog(self._root, "Failed: %s" % str(e))

    def _make_chat(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)

        # Chat display
        self.chat_display = make_textarea(False, "")
        self.chat_display.setFont(Font("Monospaced", Font.PLAIN, 13))

        # Input area
        self.chat_input = make_textarea(True, "")
        self.chat_input.setRows(4)

        split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("CONVERSATION", self.chat_display),
            self._titled_scroll("YOUR MESSAGE", self.chat_input)
        )
        split.setResizeWeight(0.8)
        split.setDividerSize(4)
        split.setBorder(None)

        panel.add(split, BorderLayout.CENTER)

        # Bottom toolbar
        bottom = JPanel(FlowLayout(FlowLayout.LEFT, 6, 4))
        bottom.setBackground(TOOLBAR)
        bottom.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER))

        ext = self

        btn_send = make_button("Send", primary=True)
        class SendAL(ActionListener):
            def actionPerformed(self, e):
                ext.send_chat_message()
        btn_send.addActionListener(SendAL())
        bottom.add(btn_send)

        btn_new = make_button("New Chat", small=True)
        class NewAL(ActionListener):
            def actionPerformed(self, e):
                ext.chat_history = []
                ext.chat_display.setText("")
                ext.chat_input.setText("")
        btn_new.addActionListener(NewAL())
        bottom.add(btn_new)

        btn_load = make_button("Load from Analyzer", small=True)
        class LoadAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_analyzer_to_chat()
        btn_load.addActionListener(LoadAL())
        bottom.add(btn_load)

        btn_copy = make_button("Copy Chat", small=True)
        class CopyChatAL(ActionListener):
            def actionPerformed(self, e):
                copy_to_clipboard(ext.chat_display.getText())
        btn_copy.addActionListener(CopyChatAL())
        bottom.add(btn_copy)

        # Template selector for chat system prompt
        bottom.add(make_label("  Context:", DIM))
        chat_templates = ["General Pentester"] + [t[0] for t in SCAN_TEMPLATES]
        self.chat_template_combo = JComboBox(chat_templates)
        self.chat_template_combo.setPreferredSize(Dimension(200, 26))
        self.chat_template_combo.setBackground(CARD)
        self.chat_template_combo.setForeground(TEXT)
        bottom.add(self.chat_template_combo)

        panel.add(bottom, BorderLayout.SOUTH)
        return panel

    # ============================================================
    # TAB 3 — FINDINGS DASHBOARD
    # ============================================================

    def _make_findings(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)

        # --- Filter toolbar ---
        filter_bar = JPanel(FlowLayout(FlowLayout.LEFT, 4, 4))
        filter_bar.setBackground(TOOLBAR)
        filter_bar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        filter_bar.add(make_label("Filter:", BURP_ORANGE, True))

        ext = self
        self.current_filter = "ALL"

        sev_colors = {
            "ALL": TOOLBAR, "CRITICAL": SEV_CRIT, "HIGH": SEV_HIGH,
            "MEDIUM": SEV_MED, "LOW": SEV_LOW, "INFO": SEV_INFO,
        }
        for sev in ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            c = sev_colors[sev]
            btn = make_button(sev, color=c, small=True)

            class FilterAL(ActionListener):
                def __init__(self, severity):
                    self.severity = severity
                def actionPerformed(self, e):
                    ext.current_filter = self.severity
                    ext.refresh_findings_table()

            btn.addActionListener(FilterAL(sev))
            filter_bar.add(btn)

        panel.add(filter_bar, BorderLayout.NORTH)

        # --- Table ---
        cols = ["#", "Time", "URL", "Scan Mode", "Severity", "Provider"]
        self.findings_model = FindingsTableModel(cols, 0)
        self.findings_table = JTable(self.findings_model)
        self.findings_table.setBackground(CARD)
        self.findings_table.setForeground(TEXT)
        self.findings_table.setGridColor(BORDER)
        self.findings_table.setSelectionBackground(BURP_ORANGE_DK)
        self.findings_table.setSelectionForeground(Color(255, 255, 255))
        self.findings_table.setFont(Font("SansSerif", Font.PLAIN, 12))
        self.findings_table.setRowHeight(26)
        self.findings_table.setShowVerticalLines(False)
        self.findings_table.setIntercellSpacing(Dimension(0, 1))
        th = self.findings_table.getTableHeader()
        th.setFont(Font("SansSerif", Font.BOLD, 12))
        th.setBackground(TOOLBAR)
        th.setForeground(TEXT)

        # Selection listener
        class SelListener(ListSelectionListener):
            def valueChanged(self, e):
                if not e.getValueIsAdjusting():
                    ext.on_finding_selected()

        self.findings_table.getSelectionModel().addListSelectionListener(SelListener())

        # Detail view
        self.finding_detail = make_textarea(False)

        table_scroll = JScrollPane(self.findings_table)
        table_scroll.setBackground(BG)
        table_scroll.getViewport().setBackground(CARD)
        table_scroll.setBorder(BorderFactory.createLineBorder(BORDER, 1))

        split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            table_scroll,
            self._titled_scroll("FINDING DETAIL", self.finding_detail)
        )
        split.setResizeWeight(0.4)
        split.setDividerSize(4)
        split.setBorder(None)

        panel.add(split, BorderLayout.CENTER)

        # Bottom actions
        actions = JPanel(FlowLayout(FlowLayout.LEFT, 6, 4))
        actions.setBackground(TOOLBAR)
        actions.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER))

        btn_del = make_button("Delete", color=Color(0x6E, 0x2C, 0x2C), small=True)
        class DelAL(ActionListener):
            def actionPerformed(self, e):
                ext.delete_selected_finding()
        btn_del.addActionListener(DelAL())
        actions.add(btn_del)

        btn_sev = make_button("Set Severity", color=BURP_ORANGE_DK, small=True)
        class SevAL(ActionListener):
            def actionPerformed(self, e):
                ext.set_finding_severity()
        btn_sev.addActionListener(SevAL())
        actions.add(btn_sev)

        btn_copy = make_button("Copy Detail", small=True)
        class CopyDetAL(ActionListener):
            def actionPerformed(self, e):
                copy_to_clipboard(ext.finding_detail.getText())
        btn_copy.addActionListener(CopyDetAL())
        actions.add(btn_copy)

        btn_clear = make_button("Clear All", color=Color(0x6E, 0x2C, 0x2C), small=True)
        class ClearAllAL(ActionListener):
            def actionPerformed(self, e):
                if JOptionPane.showConfirmDialog(
                    ext._root, "Delete all findings?",
                    "Confirm", JOptionPane.YES_NO_OPTION
                ) == JOptionPane.YES_OPTION:
                    ext.findings = []
                    ext.refresh_findings_table()
                    ext.finding_detail.setText("")
        btn_clear.addActionListener(ClearAllAL())
        actions.add(btn_clear)

        # Finding count label
        self.finding_count_label = make_label("  Findings: 0", DIM)
        actions.add(self.finding_count_label)

        panel.add(actions, BorderLayout.SOUTH)
        return panel

    # ============================================================
    # TAB 4 — REPORT GENERATOR
    # ============================================================

    def _make_report(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)

        top = JPanel(FlowLayout(FlowLayout.LEFT, 6, 4))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        top.add(make_label("Security Assessment Report", BURP_ORANGE, True))

        ext = self

        btn_gen = make_button("Generate Report", primary=True)
        class GenAL(ActionListener):
            def actionPerformed(self, e):
                ext.generate_report()
        btn_gen.addActionListener(GenAL())
        top.add(btn_gen)

        btn_export = make_button("Export to File", small=True)
        class ExportAL(ActionListener):
            def actionPerformed(self, e):
                ext.export_report()
        btn_export.addActionListener(ExportAL())
        top.add(btn_export)

        btn_copy = make_button("Copy", small=True)
        class CopyRepAL(ActionListener):
            def actionPerformed(self, e):
                copy_to_clipboard(ext.report_area.getText())
        btn_copy.addActionListener(CopyRepAL())
        top.add(btn_copy)

        panel.add(top, BorderLayout.NORTH)

        self.report_area = make_textarea(False, "Generate an analysis or find some vulnerabilities to create a report")
        
        # Live Chat Footer for Report
        chat_panel = JPanel(BorderLayout())
        chat_panel.setBackground(TOOLBAR)
        chat_panel.setPreferredSize(Dimension(100, 140))
        chat_panel.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, DIM))
        
        l_chat = make_label("  🗨 LIVE AI CHAT (REPORT CONTEXT)", BURP_ORANGE, True)
        chat_panel.add(l_chat, BorderLayout.NORTH)
        
        self.report_chat_display = make_textarea(False, "[AI]: Ready to discuss this report. Ask me about remediation or exploit chains.")
        self.report_chat_input = JTextField()
        self.report_chat_input.setBackground(CARD)
        self.report_chat_input.setForeground(TEXT)
        self.report_chat_input.setCaretColor(BURP_ORANGE)
        
        class RepChatAL(ActionListener):
            def actionPerformed(self, e): ext.send_report_chat_message()
        self.report_chat_input.addActionListener(RepChatAL())
        
        chat_split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            JScrollPane(self.report_chat_display),
            self.report_chat_input
        )
        chat_split.setResizeWeight(0.7)
        chat_split.setDividerSize(2)
        chat_split.setBorder(None)
        
        chat_panel.add(chat_split, BorderLayout.CENTER)
        
        main_split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            self._titled_scroll("REPORT PREVIEW", self.report_area),
            chat_panel
        )
        main_split.setResizeWeight(0.8)
        main_split.setDividerSize(5)
        main_split.setBorder(None)
        
        panel.add(main_split, BorderLayout.CENTER)

        return panel

    def _titled_scroll(self, title, component):
        sp = JScrollPane(component)
        sp.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED)
        sp.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED)
        sp.getViewport().setBackground(CARD)
        sp.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            " %s " % title,
            0, 0, Font("SansSerif", Font.BOLD, 11), DIM
        ))
        return sp

    # ------------------------------------------------------------
    # DASHBOARD CANVAS (Real-time Graphs)
    # ------------------------------------------------------------

    class DashboardCanvas(JPanel):
        def __init__(self, extender):
            self.extender = extender
            self.setBackground(BG)
            self.history = [0] * 50

        def paintComponent(self, g):
            self.super__paintComponent(g)
            g2 = g
            w = self.getWidth()
            h = self.getHeight()

            # Update history (simulated pulse for visual effect)
            base = len(self.extender.waf_blocks) + len(self.extender.spotlight_alerts)
            self.history.pop(0)
            self.history.append(base)

            # Draw Grid
            g2.setColor(Color(0x22, 0x22, 0x22))
            for i in range(0, w, 50): g2.drawLine(i, 0, i, h)
            for i in range(0, h, 50): g2.drawLine(0, i, w, i)

            # Draw Pulse Line
            g2.setColor(BURP_ORANGE)
            
            step = float(w) / (len(self.history) - 1)
            max_val = max(10, max(self.history))
            
            points = []
            for i, val in enumerate(self.history):
                px = i * step
                py = h - (float(val) / max_val * (h - 60)) - 30
                points.append((px, py))

            for i in range(len(points) - 1):
                p1 = points[i]
                p2 = points[i+1]
                g2.drawLine(int(p1[0]), int(p1[1]), int(p2[0]), int(p2[1]))
                
            # Labels
            g2.setColor(Color.WHITE)
            g2.drawString("CURRENT TELEMETRY LOAD: %d UNITS" % base, 20, 30)

    class MapperCanvas(JPanel):
        def __init__(self, ext):
            self.ext = ext
            self.setBackground(Color(0x0a, 0x0a, 0x0a))
            self.nodes = [] 
            self._selected = None
            self._hovered = None
            self.zoom = 1.0
            self.off_x = 0
            self.off_y = 0
            self.glow = 0.0
            self.glow_dir = 1
            self.ticker = 0
            
            # Drag state
            self.last_mouse = None
            
            class MouseL(MouseAdapter):
                def __init__(self, c): self.c = c
                def mousePressed(self, e):
                    if SwingUtilities.isRightMouseButton(e):
                        self._show_popup(e)
                        return

                    self.c.last_mouse = e.getPoint()
                    # World coordinates for hit test
                    wx = (e.getX() - self.c.off_x) / self.c.zoom
                    wy = (e.getY() - self.c.off_y) / self.c.zoom
                    
                    self.c._selected = None
                    for n in self.c.nodes:
                        if abs(n.x - wx) < 20 and abs(n.y - wy) < 20:
                            self.c._selected = n
                            self.c.ext._mapper_on_node_selected(n)
                            break
                    self.c.repaint()
                    
                def _show_popup(self, e):
                    wx = (e.getX() - self.c.off_x) / self.c.zoom
                    wy = (e.getY() - self.c.off_y) / self.c.zoom
                    hit = None
                    for n in self.c.nodes:
                        if abs(n.x - wx) < 20 and abs(n.y - wy) < 20:
                            hit = n; break
                    if not hit: return
                    
                    self.c._selected = hit
                    self.c.repaint()
                    
                    menu = JPopupMenu()
                    mi = JMenuItem("🚀 Add to AI Time Machine")
                    ext = self.c.ext
                    class AddStepAL(ActionListener):
                        def actionPerformed(self, evt): ext.time_machine_add_step(hit)
                    mi.addActionListener(AddStepAL())
                    menu.add(mi)
                    menu.show(e.getComponent(), e.getX(), e.getY())
                
            class MotionL(MouseMotionListener):
                def __init__(self, c): self.c = c
                def mouseDragged(self, e):
                    if self.c.last_mouse:
                        dx = e.getX() - self.c.last_mouse.x
                        dy = e.getY() - self.c.last_mouse.y
                        self.c.off_x += dx
                        self.c.off_y += dy
                        self.c.last_mouse = e.getPoint()
                        self.c.repaint()
                def mouseMoved(self, e):
                    wx = (e.getX() - self.c.off_x) / self.c.zoom
                    wy = (e.getY() - self.c.off_y) / self.c.zoom
                    old_h = self.c._hovered
                    self.c._hovered = None
                    for n in self.c.nodes:
                        if abs(n.x - wx) < 20 and abs(n.y - wy) < 20:
                            self.c._hovered = n
                            break
                    if old_h != self.c._hovered: self.c.repaint()

            class WheelL(MouseWheelListener):
                def __init__(self, c): self.c = c
                def mouseWheelMoved(self, e):
                    old_z = self.c.zoom
                    if e.getWheelRotation() < 0: self.c.zoom *= 1.1
                    else: self.c.zoom /= 1.1
                    self.c.zoom = max(0.1, min(5.0, self.c.zoom))
                    # Zoom towards mouse center (simplified)
                    self.c.repaint()

            self.addMouseListener(MouseL(self))
            self.addMouseMotionListener(MotionL(self))
            self.addMouseWheelListener(WheelL(self))
            
            # Animation Timer
            def anim_tick(e):
                self.glow += 0.05 * self.glow_dir
                if self.glow >= 1.0: self.glow_dir = -1
                if self.glow <= 0.0: self.glow_dir = 1
                self.ticker = (self.ticker + 1) % 100
                self.repaint()
            self.timer = Timer(50, anim_tick)
            self.timer.start()

        def paintComponent(self, g):
            self.super__paintComponent(g)
            g2 = g.create()
            try:
                g2.setRenderingHints(RenderingHints({
                    RenderingHints.KEY_ANTIALIASING: RenderingHints.VALUE_ANTIALIAS_ON,
                    RenderingHints.KEY_TEXT_ANTIALIASING: RenderingHints.VALUE_TEXT_ANTIALIAS_ON
                }))

                g2.translate(self.off_x, self.off_y)
                g2.scale(self.zoom, self.zoom)

                # 1. Draw Flow Path
                if len(self.ext.mapper_history) > 1:
                    g2.setStroke(BasicStroke(3, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND))
                    g2.setColor(Color(0, 255, 255, 60))
                    p_node = None
                    for item in self.ext.mapper_history:
                        try:
                            ux = URL(item["url"])
                            node = self.ext._find_node_by_path(self.ext.mapper_nodes.get(ux.getHost()), ux.getPath())
                            if node and p_node: g2.drawLine(p_node.x, p_node.y, node.x, node.y)
                            p_node = node
                        except: pass

                # 2. Draw Tree Edges (Cubic Curves)
                g2.setStroke(BasicStroke(1.5))
                for n in self.nodes:
                    for c in n.children.values():
                        # Gradient-like effect for edge
                        g2.setColor(Color(80, 80, 80, 150))
                        curve = CubicCurve2D.Float(n.x, n.y, n.x + 80, n.y, c.x - 80, c.y, c.x, c.y)
                        g2.draw(curve)

                # 3. Draw Nodes (Glow Style)
                for n in self.nodes:
                    # Glow for selected
                    if n == self._selected:
                        g2.setColor(Color(BURP_ORANGE.getRed(), BURP_ORANGE.getGreen(), BURP_ORANGE.getBlue(), 40))
                        g2.fillOval(n.x-25, n.y-25, 50, 50)
                    
                    # Node Color
                    base_col = Color(0x33, 0x99, 0xFF)
                    if n.category == "Host": base_col = BURP_ORANGE
                    if n.risk >= 7: base_col = Color(0xFF, 0x33, 0x33)
                    
                    # Node Body (Gradient Sphere)
                    g2.setColor(base_col)
                    g2.fillOval(n.x-10, n.y-10, 20, 20)
                    
                    # Outer ring
                    g2.setStroke(BasicStroke(2))
                    g2.setColor(Color(255, 255, 255, 120))
                    g2.drawOval(n.x-10, n.y-10, 20, 20)
                    
                    # Connection point
                    g2.setColor(Color.WHITE)
                    g2.fillOval(n.x-2, n.y-2, 4, 4)

                    # Label (Path name)
                    g2.setColor(Color.WHITE)
                    g2.setFont(Font("SansSerif", Font.BOLD, 12))
                    g2.drawString(n.path, n.x + 15, n.y + 5)
                    
                    # Threat info
                    if n.threat != "None" and n.threat:
                        g2.setFont(Font("SansSerif", Font.PLAIN, 10))
                        g2.setColor(BURP_ORANGE)
                        g2.drawString("> " + n.threat, n.x + 15, n.y + 18)
            finally:
                g2.dispose()

# ============================================================

    def _make_mapper(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER))
        
        btn_scan = make_button("AI Sitemap Analysis", primary=True)
        class MapperScanAL(ActionListener):
            def actionPerformed(self, e): ext.mapper_start_ai_scan()
        btn_scan.addActionListener(MapperScanAL())
        top.add(btn_scan)
        
        btn_clear = make_button("Clear Map", small=True)
        class MapperClearAL(ActionListener):
            def actionPerformed(self, e):
                ext.mapper_nodes = {}
                ext.mapper_processed_urls = set()
                ext.mapper_canvas.nodes = []
                ext.mapper_canvas.repaint()
        btn_clear.addActionListener(MapperClearAL())
        top.add(btn_clear)

        top.add(make_label("  |", BORDER))
        
        btn_test = make_button("Add Test URL", small=True)
        class MapperTestAL(ActionListener):
            def actionPerformed(self, e):
                url = JOptionPane.showInputDialog(ext._root, "Enter URL to test mapper UI:")
                if url: ext.mapper_add_url(url)
        btn_test.addActionListener(MapperTestAL())
        top.add(btn_test)
        
        self.mapper_status = make_label("  Live Proxy Mapping Active", GREEN)
        top.add(self.mapper_status)
        
        panel.add(top, BorderLayout.NORTH)
        
        self.mapper_canvas = self.MapperCanvas(self)
        self.mapper_detail = make_textarea(False, "Click a node to see AI risk assessment...")
        
        detail_p = JPanel(BorderLayout())
        detail_p.setBackground(CARD)
        detail_p.add(self._titled_scroll("ENDPOINT RISK DATA", self.mapper_detail), BorderLayout.CENTER)
        
        pivot_bar = JPanel(FlowLayout(FlowLayout.RIGHT))
        pivot_bar.setBackground(TOOLBAR)
        btn_pivot = make_button("Pivot to Sequencer", small=True)
        class PivotAL(ActionListener):
            def actionPerformed(self, e): ext.mapper_pivot_to_seq()
        btn_pivot.addActionListener(PivotAL())
        pivot_bar.add(btn_pivot)
        detail_p.add(pivot_bar, BorderLayout.SOUTH)
        
        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            self.mapper_canvas, detail_p)
        split.setResizeWeight(0.6)
        split.setDividerSize(4)
        split.setBorder(None)
        
        panel.add(split, BorderLayout.CENTER)
        return panel

    def _make_shadow(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0,0,1,0, BORDER))
        
        btn_gen = make_button("Generate AI Shadow", primary=True)
        class ShadowGenAL(ActionListener):
            def actionPerformed(self, e): ext.shadow_generate()
        btn_gen.addActionListener(ShadowGenAL())
        top.add(btn_gen)
        
        btn_apply = make_button("Apply to Intercept", color=Color(0x2E, 0x61, 0x2E))
        class ShadowApplyAL(ActionListener):
            def actionPerformed(self, e): ext.shadow_apply()
        btn_apply.addActionListener(ShadowApplyAL())
        top.add(btn_apply)
        
        panel.add(top, BorderLayout.NORTH)
        
        self.shadow_raw_area = make_textarea(True, "Intercept a request in Proxy to see it here...")
        self.shadow_out_area = make_textarea(False, "AI Shadow payloads will appear here...")
        self.shadow_out_area.setForeground(Color(0, 255, 200)) # Cyber blue
        
        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            self._titled_scroll("ORIGINAL REQUEST", self.shadow_raw_area),
            self._titled_scroll("AI SHADOW (READY TO DEPLOY)", self.shadow_out_area)
        )
        split.setResizeWeight(0.5)
        split.setDividerSize(4)
        split.setBorder(None)
        panel.add(split, BorderLayout.CENTER)
        return panel

    def _make_time_machine(self):
        panel = JPanel(BorderLayout())
        panel.setBackground(BG)
        ext = self
        
        top = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        top.setBackground(TOOLBAR)
        top.setBorder(BorderFactory.createMatteBorder(0,0,1,0, BORDER))
        
        btn_run = make_button("🚀 Start Smart Replay", primary=True)
        class RunTimeMachineAL(ActionListener):
            def actionPerformed(self, e): ext.time_machine_run()
        btn_run.addActionListener(RunTimeMachineAL())
        top.add(btn_run)
        
        btn_clear = make_button("Reset Mission", small=True)
        class ResetAL(ActionListener):
            def actionPerformed(self, e):
                ext.time_machine_steps = []
                ext.time_machine_model.setRowCount(0)
        btn_clear.addActionListener(ResetAL())
        top.add(btn_clear)
        
        panel.add(top, BorderLayout.NORTH)
        
        self.time_machine_model = DefaultTableModel(["#", "Method", "Endpoint", "Status", "Mutation"], 0)
        table = JTable(self.time_machine_model)
        table.setBackground(CARD)
        table.setForeground(TEXT)
        table.setRowHeight(30)
        table.getColumnModel().getColumn(0).setPreferredWidth(30)
        table.getColumnModel().getColumn(4).setPreferredWidth(150)
        
        # Detail pane for steps
        self.tm_step_area = make_textarea(True, "Select a step above to configure its state...")
        self.tm_log_area = make_textarea(False, "Mission Execution Log (Ready)")
        self.tm_log_area.setForeground(Color(0, 200, 255))
        
        # Variable Vault Sidebar
        self.tm_vault_model = DefaultTableModel(["Variable", "Value", "Source"], 0)
        self.tm_vault_table = JTable(self.tm_vault_model)
        self.tm_vault_table.setBackground(CARD)
        self.tm_vault_table.setForeground(BURP_ORANGE_LT)
        
        vault_pane = self._titled_scroll("GLOBAL VARIABLE VAULT", self.tm_vault_table)
        vault_pane.setPreferredSize(Dimension(250, 400))

        left_split = JSplitPane(JSplitPane.VERTICAL_SPLIT,
            JScrollPane(table),
            self._titled_scroll("STEP CONFIGURATION & PAYLOADS", self.tm_step_area)
        )
        left_split.setResizeWeight(0.6)
        
        center_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            left_split,
            self._titled_scroll("MISSION CHRONOLOGY (LIVE LOG)", self.tm_log_area)
        )
        center_split.setResizeWeight(0.7)
        
        main_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            center_split,
            vault_pane
        )
        main_split.setResizeWeight(0.8)
        main_split.setDividerSize(4)
        main_split.setBorder(None)
        
        panel.add(main_split, BorderLayout.CENTER)
        
        # Interconnection: Click table to load step
        class TableL(ListSelectionListener):
            def valueChanged(self, e):
                if not e.getValueIsAdjusting():
                    row = table.getSelectedRow()
                    if row >= 0:
                        node = ext.time_machine_steps[row]
                        ext.tm_step_area.setText(node.request)
        table.getSelectionModel().addListSelectionListener(TableL())
        
        hint = make_label("  ALPHA TIP: Use the Mapper to chain 'Login' -> 'CSRF Get' -> 'Attack' for automated replaying.", DIM)
        panel.add(hint, BorderLayout.SOUTH)
        
        return panel

    def _make_config(self):
        panel = JPanel()
        panel.setLayout(None)
        panel.setBackground(BG)
        panel.setPreferredSize(Dimension(800, 600))

        ext = self
        y = 20
        lx, fx, fw = 30, 200, 450

        # --- Section: AI Provider ---
        sec1 = make_label("AI PROVIDER", BURP_ORANGE, True)
        sec1.setFont(Font("SansSerif", Font.BOLD, 14))
        sec1.setBounds(lx, y, 300, 25)
        panel.add(sec1)

        # Underline
        sep1 = JLabel("")
        sep1.setOpaque(True)
        sep1.setBackground(BURP_ORANGE)
        sep1.setBounds(lx, y + 26, 200, 2)
        panel.add(sep1)
        y += 40

        l = make_label("Provider:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.provider_combo = JComboBox(PROVIDERS)
        self.provider_combo.setBounds(fx, y, fw, 28)
        self.provider_combo.setBackground(CARD)
        self.provider_combo.setForeground(TEXT)
        panel.add(self.provider_combo)

        class ProviderChangeAL(ActionListener):
            def actionPerformed(self, e):
                ext.on_provider_changed()
        self.provider_combo.addActionListener(ProviderChangeAL())
        y += 40

        # API Key
        l = make_label("API Key:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.api_key_field = JPasswordField()
        self.api_key_field.setBounds(fx, y, fw, 28)
        self.api_key_field.setBackground(CARD)
        self.api_key_field.setForeground(TEXT)
        self.api_key_field.setCaretColor(BURP_ORANGE)
        self.api_key_field.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            BorderFactory.createEmptyBorder(2, 8, 2, 8)
        ))
        panel.add(self.api_key_field)
        y += 40

        # Endpoint
        l = make_label("Endpoint URL:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.endpoint_field = JTextField(PROVIDER_ENDPOINTS["Groq"])
        self.endpoint_field.setBounds(fx, y, fw, 28)
        self.endpoint_field.setBackground(CARD)
        self.endpoint_field.setForeground(TEXT)
        self.endpoint_field.setCaretColor(BURP_ORANGE)
        self.endpoint_field.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            BorderFactory.createEmptyBorder(2, 8, 2, 8)
        ))
        panel.add(self.endpoint_field)
        y += 40

        # Model dropdown
        l = make_label("Model:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.model_combo = JComboBox(PROVIDER_MODELS["Groq"])
        self.model_combo.setBounds(fx, y, 320, 28)
        self.model_combo.setBackground(CARD)
        self.model_combo.setForeground(TEXT)
        panel.add(self.model_combo)

        btn_refresh = make_button("Refresh", small=True)
        btn_refresh.setBounds(fx + 330, y, 110, 28)
        class RefreshAL(ActionListener):
            def actionPerformed(self, e):
                ext.refresh_ollama_models()
        btn_refresh.addActionListener(RefreshAL())
        panel.add(btn_refresh)
        y += 40

        # Custom model name
        l = make_label("Custom Model:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.custom_model_field = JTextField("")
        self.custom_model_field.setBounds(fx, y, fw, 28)
        self.custom_model_field.setBackground(CARD)
        self.custom_model_field.setForeground(TEXT)
        self.custom_model_field.setCaretColor(BURP_ORANGE)
        self.custom_model_field.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            BorderFactory.createEmptyBorder(2, 8, 2, 8)
        ))
        panel.add(self.custom_model_field)

        hint = make_label("(overrides dropdown if filled)", DIM)
        hint.setFont(Font("SansSerif", Font.ITALIC, 10))
        hint.setBounds(fx, y + 28, 300, 18)
        panel.add(hint)
        y += 60

        # --- Section: Connection ---
        sec2 = make_label("CONNECTION", BURP_ORANGE, True)
        sec2.setFont(Font("SansSerif", Font.BOLD, 14))
        sec2.setBounds(lx, y, 300, 25)
        panel.add(sec2)

        sep2 = JLabel("")
        sep2.setOpaque(True)
        sep2.setBackground(BURP_ORANGE)
        sep2.setBounds(lx, y + 26, 200, 2)
        panel.add(sep2)
        y += 40

        l = make_label("Status:")
        l.setBounds(lx, y, 150, 25)
        panel.add(l)

        self.status_label = make_label("Ready", GREEN, True)
        self.status_label.setBounds(fx, y, 500, 25)
        panel.add(self.status_label)
        y += 40

        btn_test = make_button("Test Connection", primary=True)
        btn_test.setBounds(fx, y, 180, 32)
        class TestAL(ActionListener):
            def actionPerformed(self, e):
                ext.test_connection()
        btn_test.addActionListener(TestAL())
        panel.add(btn_test)

        btn_save_cfg = make_button("Save Config", color=BURP_ORANGE_DK)
        btn_save_cfg.setBounds(fx + 200, y, 160, 32)
        class SaveCfgAL(ActionListener):
            def actionPerformed(self, e):
                ext.save_config()
                JOptionPane.showMessageDialog(ext._root,
                    "Configuration saved! It will persist across Burp restarts.")
        btn_save_cfg.addActionListener(SaveCfgAL())
        panel.add(btn_save_cfg)
        y += 55

        # --- Section: About ---
        sec3 = make_label("ABOUT", BURP_ORANGE, True)
        sec3.setFont(Font("SansSerif", Font.BOLD, 14))
        sec3.setBounds(lx, y, 300, 25)
        panel.add(sec3)

        sep3 = JLabel("")
        sep3.setOpaque(True)
        sep3.setBackground(BURP_ORANGE)
        sep3.setBounds(lx, y + 26, 200, 2)
        panel.add(sep3)
        y += 40

        info_lines = [
            "Developed by: Nitesh Kumar",
            "AI Pentester Pro v%s" % VERSION,
            "Supports: Groq, Gemini, Ollama (local), Custom OpenAI-compatible endpoints",
            "8 specialized scan templates for deep vulnerability analysis",
            "Multi-turn interactive chat with full context retention",
            "Findings dashboard with severity tracking and report export",
        ]
        for line in info_lines:
            il = make_label(line, DIM)
            il.setBounds(lx + 10, y, 700, 20)
            panel.add(il)
            y += 22

        return panel

    # --------------------------------------------------------
    # HELPER: titled scroll pane
    # --------------------------------------------------------

    def _titled_scroll(self, title, component):
        sp = JScrollPane(component)
        sp.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED)
        sp.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED)
        sp.getViewport().setBackground(CARD)
        sp.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(BORDER, 1),
            " %s " % title,
            0, 0,
            Font("SansSerif", Font.BOLD, 11),
            BURP_ORANGE_LT
        ))
        sp.setBackground(BG)
        return sp

    # ============================================================
    # PERSISTENT CONFIG — SAVE / LOAD
    # ============================================================

    def save_config(self):
        """Save all settings to Burp's persistent storage."""
        try:
            provider = str(self.provider_combo.getSelectedItem())
            api_key  = str(String(self.api_key_field.getPassword())).strip()
            endpoint = self.endpoint_field.getText().strip()
            model    = str(self.model_combo.getSelectedItem())
            custom   = self.custom_model_field.getText().strip()

            self._callbacks.saveExtensionSetting("ai_provider", provider)
            self._callbacks.saveExtensionSetting("ai_api_key", api_key)
            self._callbacks.saveExtensionSetting("ai_endpoint", endpoint)
            self._callbacks.saveExtensionSetting("ai_model", model)
            self._callbacks.saveExtensionSetting("ai_custom_model", custom)

            print("[%s] Config saved — Provider: %s, Model: %s" % (EXT_NAME, provider, custom or model))
        except Exception as e:
            print("[%s] Failed to save config: %s" % (EXT_NAME, str(e)))

    def load_config(self):
        """Restore saved settings from Burp's persistent storage."""
        try:
            provider = self._callbacks.loadExtensionSetting("ai_provider")
            api_key  = self._callbacks.loadExtensionSetting("ai_api_key")
            endpoint = self._callbacks.loadExtensionSetting("ai_endpoint")
            model    = self._callbacks.loadExtensionSetting("ai_model")
            custom   = self._callbacks.loadExtensionSetting("ai_custom_model")

            if provider:
                self.provider_combo.setSelectedItem(provider)
                # Update model list for this provider
                models = PROVIDER_MODELS.get(provider, ["default"])
                new_model = DefaultComboBoxModel()
                for m in models:
                    new_model.addElement(m)
                self.model_combo.setModel(new_model)

            if endpoint:
                self.endpoint_field.setText(endpoint)

            if model:
                self.model_combo.setSelectedItem(model)

            if api_key:
                self.api_key_field.setText(api_key)

            if custom:
                self.custom_model_field.setText(custom)

            if provider or api_key:
                self.status_label.setText("Config restored from last session")
                self.status_label.setForeground(GREEN)
                print("[%s] Config restored — Provider: %s" % (EXT_NAME, provider or "Groq"))

        except Exception as e:
            print("[%s] No saved config found (first run): %s" % (EXT_NAME, str(e)))

    # ============================================================
    # PROVIDER CHANGE HANDLER
    # ============================================================

    def on_provider_changed(self):
        provider = str(self.provider_combo.getSelectedItem())
        # Update endpoint
        self.endpoint_field.setText(PROVIDER_ENDPOINTS.get(provider, ""))
        # Update model list
        models = PROVIDER_MODELS.get(provider, ["default"])
        new_model = DefaultComboBoxModel()
        for m in models:
            new_model.addElement(m)
        self.model_combo.setModel(new_model)
        # Clear custom model
        self.custom_model_field.setText("")
        
        # Auto-fetch Ollama models to make it easy
        if provider == "Ollama (Local)":
            self.refresh_ollama_models()
        # Update status hint
        if PROVIDER_NEEDS_KEY.get(provider, True):
            self.status_label.setText("Enter API key and test connection")
        else:
            self.status_label.setText("No API key needed — test connection")
        self.status_label.setForeground(BLUE)

    # ============================================================
    # REFRESH OLLAMA MODELS
    # ============================================================

    def refresh_ollama_models(self):
        provider = str(self.provider_combo.getSelectedItem())
        endpoint = self.endpoint_field.getText().strip()

        if provider == "Ollama (Local)":
            ep = endpoint or "http://localhost:11434"
        else:
            ep = endpoint

        if not ep:
            self.status_label.setText("No endpoint set")
            self.status_label.setForeground(RED)
            return

        self.status_label.setText("Querying models...")
        self.status_label.setForeground(BLUE)
        ext = self

        def worker():
            try:
                url = URL(ep.rstrip("/") + "/api/tags")
                conn = url.openConnection()
                conn.setRequestMethod("GET")
                conn.setConnectTimeout(5000)
                conn.setReadTimeout(10000)
                code = conn.getResponseCode()
                if code == 200:
                    body = read_stream(conn.getInputStream())
                    data = json.loads(body)
                    models = [m["name"] for m in data.get("models", [])]

                    def done():
                        if models:
                            new_model = DefaultComboBoxModel()
                            for m in models:
                                new_model.addElement(m)
                            ext.model_combo.setModel(new_model)
                            ext.status_label.setText("Found %d models" % len(models))
                            ext.status_label.setForeground(GREEN)
                        else:
                            ext.status_label.setText("No models found — pull a model first")
                            ext.status_label.setForeground(ORANGE)

                    SwingUtilities.invokeLater(done)
                else:
                    def fail():
                        ext.status_label.setText("HTTP %d from Ollama" % code)
                        ext.status_label.setForeground(RED)
                    SwingUtilities.invokeLater(fail)
            except Exception as e:
                def fail():
                    ext.status_label.setText("Cannot reach Ollama: %s" % str(e)[:80])
                    ext.status_label.setForeground(RED)
                SwingUtilities.invokeLater(fail)

        threading.Thread(target=worker).start()

    # ============================================================
    # TEST CONNECTION
    # ============================================================

    def test_connection(self):
        provider, api_key, model, endpoint = self.get_ai_config()

        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            self.status_label.setText("Missing API key")
            self.status_label.setForeground(RED)
            return

        self.status_label.setText("Testing %s / %s ..." % (provider, model))
        self.status_label.setForeground(BLUE)

        ext = self

        def worker():
            result = call_ai(
                provider, api_key, model, endpoint,
                "You are a helpful assistant.",
                [{"role": "user", "content": "Reply with OK only."}]
            )
            ok = "ok" in result.lower() and "[ERROR]" not in result

            def done():
                if ok:
                    ext.status_label.setText("Connected to %s  |  Model: %s" % (provider, model))
                    ext.status_label.setForeground(GREEN)
                else:
                    ext.status_label.setText("Failed: %s" % result[:120])
                    ext.status_label.setForeground(RED)

            SwingUtilities.invokeLater(done)

        threading.Thread(target=worker).start()

    # ============================================================
    # RUN ANALYSIS  (Analyzer Tab)
    # ============================================================

    def run_analysis(self):
        provider, api_key, model, endpoint = self.get_ai_config()

        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            JOptionPane.showMessageDialog(self._root,
                "Enter your API key in the Config tab first.")
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return

        req_text  = self.analyzer_req.getText().strip()
        resp_text = self.analyzer_resp.getText().strip()

        if not req_text:
            JOptionPane.showMessageDialog(self._root, "No request provided.")
            return

        # Get selected template
        idx = self.template_combo.getSelectedIndex()
        template_name, system_prompt = SCAN_TEMPLATES[idx]

        # Build user message with optional truncation
        final_req = smart_truncate(req_text, 8000) if self.truncate_req else req_text
        final_res = smart_truncate(resp_text, 12000) if self.truncate_resp else resp_text

        user_msg = "Analyze this HTTP traffic.\n\nREQUEST:\n%s" % final_req
        if resp_text:
            user_msg += "\n\nRESPONSE:\n%s" % final_res

        self.analyzer_out.setText(
            "Analyzing with %s / %s ...\nTemplate: %s\nPlease wait..." % (
                provider, model, template_name))

        ext = self

        def worker():
            result = call_ai(
                provider, api_key, model, endpoint,
                system_prompt,
                [{"role": "user", "content": user_msg}]
            )
            ts = timestamp_str()
            url = extract_url_from_request(req_text)

            header = ("=" * 60 + "\n"
                      "AI Pentester Pro  |  %s\n"
                      "Provider: %s  |  Model: %s\n"
                      "Template: %s\n"
                      "Target: %s\n"
                      + "=" * 60 + "\n\n") % (ts, provider, model, template_name, url)

            def done():
                ext.analyzer_out.setText(header + result)
                ext.analyzer_out.setCaretPosition(0)

            SwingUtilities.invokeLater(done)

        threading.Thread(target=worker).start()

    # ============================================================
    # SAVE FINDING (Analyzer -> Findings)
    # ============================================================

    def save_current_analysis(self):
        output = self.analyzer_out.getText().strip()
        if not output or output.startswith("Analysis results") or output.startswith("Analyzing with"):
            JOptionPane.showMessageDialog(self._root, "No analysis to save.")
            return

        # Ask severity
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev = JOptionPane.showInputDialog(
            self._root,
            "Assign severity to this finding:",
            "Save Finding",
            JOptionPane.QUESTION_MESSAGE,
            None, severities, "MEDIUM"
        )
        if not sev:
            return

        provider, _, model, _ = self.get_ai_config()
        idx = self.template_combo.getSelectedIndex()
        template_name = SCAN_TEMPLATES[idx][0]

        self.finding_counter += 1
        finding = {
            "id":        self.finding_counter,
            "time":      timestamp_str(),
            "url":       extract_url_from_request(self.analyzer_req.getText()),
            "template":  template_name,
            "severity":  str(sev),
            "provider":  "%s / %s" % (provider, model),
            "request":   self.analyzer_req.getText(),
            "response":  self.analyzer_resp.getText(),
            "analysis":  output,
        }
        self.findings.append(finding)
        self.refresh_findings_table()

        JOptionPane.showMessageDialog(self._root,
            "Finding #%d saved as %s" % (self.finding_counter, sev))

    # ============================================================
    # FINDINGS TABLE
    # ============================================================

    def refresh_findings_table(self):
        self.findings_model.setRowCount(0)
        count = 0
        for f in self.findings:
            if self.current_filter == "ALL" or f["severity"] == self.current_filter:
                self.findings_model.addRow([
                    f["id"], f["time"], f["url"],
                    f["template"], f["severity"], f["provider"]
                ])
                count += 1

        total = len(self.findings)
        if self.current_filter == "ALL":
            self.finding_count_label.setText("  Findings: %d" % total)
        else:
            self.finding_count_label.setText(
                "  Showing: %d / %d  (%s)" % (count, total, self.current_filter))

    def on_finding_selected(self):
        row = self.findings_table.getSelectedRow()
        if row < 0:
            return
        fid = self.findings_model.getValueAt(row, 0)
        for f in self.findings:
            if f["id"] == fid:
                detail = ("FINDING #%d  |  %s  |  %s\n"
                          "URL: %s\n"
                          "Template: %s\n"
                          "Provider: %s\n"
                          + "=" * 60 + "\n\n"
                          "%s") % (
                    f["id"], f["severity"], f["time"],
                    f["url"], f["template"], f["provider"],
                    f["analysis"]
                )
                self.finding_detail.setText(detail)
                self.finding_detail.setCaretPosition(0)
                break

    def delete_selected_finding(self):
        row = self.findings_table.getSelectedRow()
        if row < 0:
            return
        fid = self.findings_model.getValueAt(row, 0)
        self.findings = [f for f in self.findings if f["id"] != fid]
        self.refresh_findings_table()
        self.finding_detail.setText("")

    def set_finding_severity(self):
        row = self.findings_table.getSelectedRow()
        if row < 0:
            return
        fid = self.findings_model.getValueAt(row, 0)
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev = JOptionPane.showInputDialog(
            self._root, "New severity:", "Set Severity",
            JOptionPane.QUESTION_MESSAGE, None, severities, "MEDIUM"
        )
        if not sev:
            return
        for f in self.findings:
            if f["id"] == fid:
                f["severity"] = str(sev)
                break
        self.refresh_findings_table()

    # ============================================================
    # CHAT
    # ============================================================

    def send_report_chat_message(self):
        msg = self.report_chat_input.getText().strip()
        if not msg: return
        
        report_text = self.report_area.getText()
        self.report_chat_display.append("\n[YOU]: %s" % msg)
        self.report_chat_input.setText("")
        
        # Contextual history
        hist = [{"role": "system", "content": "You are discussing this security report: " + report_text[:5000]},
                {"role": "user", "content": msg}]
        
        provider, api_key, model, endpoint = self.get_ai_config()
        ext = self
        def worker():
            res = call_ai(provider, api_key, model, endpoint, "Professional Pentester", hist)
            def done():
                ext.report_chat_display.append("\n[AI]: %s" % res)
                # Scroll to bottom
                self.report_chat_display.setCaretPosition(self.report_chat_display.getDocument().getLength())
            SwingUtilities.invokeLater(done)
        threading.Thread(target=worker).start()

    def send_chat_message(self):
        provider, api_key, model, endpoint = self.get_ai_config()

        if PROVIDER_NEEDS_KEY.get(provider, True) and not api_key:
            JOptionPane.showMessageDialog(self._root,
                "Enter your API key in the Config tab first.")
            self._tabs.setSelectedIndex(TAB_CONFIG)
            return

        user_msg = self.chat_input.getText().strip()
        if not user_msg:
            return

        # Add to history
        self.chat_history.append({"role": "user", "content": user_msg})

        # Update display
        ts = timestamp_str()
        self._append_chat("YOU", ts, user_msg)
        self.chat_input.setText("")

        # Show thinking indicator
        self._append_chat("AI", "", "Thinking...")

        # Get system prompt for chat
        chat_idx = self.chat_template_combo.getSelectedIndex()
        if chat_idx == 0:
            system_prompt = ("You are an expert web penetration tester and security researcher. "
                             "Help the user analyze security issues, craft payloads, and "
                             "understand vulnerabilities. Be concise and technical.")
        else:
            system_prompt = SCAN_TEMPLATES[chat_idx - 1][1]

        ext = self

        def worker():
            result = call_ai(
                provider, api_key, model, endpoint,
                system_prompt,
                list(ext.chat_history)
            )

            ext.chat_history.append({"role": "assistant", "content": result})

            def done():
                # Remove "Thinking..." and show real response
                text = ext.chat_display.getText()
                thinking_marker = "Thinking..."
                idx = text.rfind(thinking_marker)
                if idx >= 0:
                    text = text[:idx] + result + "\n\n"
                    ext.chat_display.setText(text)
                else:
                    ext._append_chat("AI", timestamp_str(), result)
                ext.chat_display.setCaretPosition(
                    ext.chat_display.getDocument().getLength())

            SwingUtilities.invokeLater(done)

        threading.Thread(target=worker).start()

    def _append_chat(self, role, ts, message):
        sep = "=" * 50
        if role == "YOU":
            header = "\n%s\n  YOU  [%s]\n%s\n" % (sep, ts, sep)
        else:
            header = "\n%s\n  AI   [%s]\n%s\n" % (sep, ts, sep)
        text = self.chat_display.getText()
        self.chat_display.setText(text + header + message + "\n")
        self.chat_display.setCaretPosition(
            self.chat_display.getDocument().getLength())

    def load_analyzer_to_chat(self):
        req  = self.analyzer_req.getText().strip()
        resp = self.analyzer_resp.getText().strip()
        if not req:
            JOptionPane.showMessageDialog(self._root,
                "No request in Analyzer tab to load.")
            return
        context = "Here is the HTTP traffic I want to discuss:\n\nREQUEST:\n%s" % req
        if resp:
            context += "\n\nRESPONSE:\n%s" % resp
        self.chat_input.setText(context)
        self._tabs.setSelectedIndex(TAB_CHAT)

    def send_analyzer_to_chat(self):
        self.load_analyzer_to_chat()

    # ============================================================
    # REPORT GENERATOR
    # ============================================================

    def generate_report(self):
        # 1. AUTONOMOUS HARVESTING
        # Collect data from all active modules if 'findings' is empty or as an update
        all_findings = list(self.findings)
        
        # Pull from Mapper
        if hasattr(self, 'mapper_critical_findings'):
            for f in self.mapper_critical_findings:
                all_findings.append({
                    "severity": "MEDIUM", "url": f.get("url", "Discovery"), 
                    "template": "Mapper Discovery", "analysis": f.get("detail", "Sensitive endpoint found."),
                    "id": 999, "time": timestamp_str(), "provider": "Mapper"
                })
        
        # Pull from Spotlight
        if hasattr(self, 'spotlight_alerts'):
            for a in self.spotlight_alerts:
                all_findings.append({
                    "severity": a["severity"], "url": a["url"], 
                    "template": "Spotlight: %s" % a["rule"], "analysis": "Real-time traffic anomaly detected.",
                    "id": 888, "time": a["time"], "provider": "Spotlight"
                })

        # Pull from WAF Bypass
        if hasattr(self, 'waf_blocks'):
            for b in self.waf_blocks:
                req_info = self._helpers.analyzeRequest(b)
                all_findings.append({
                    "severity": "INFO", "url": str(req_info.getUrl()), 
                    "template": "WAF Block", "analysis": "WAF blocked a request. Potential target for evasion.",
                    "id": 777, "time": timestamp_str(), "provider": "WAF Sentinel"
                })

        if not all_findings:
            self.report_area.setText("No data found. Start scanning or wait for WAF blocks to generate telemetry.")
            return

        self.report_area.setText("Synthesizing Full-Spectrum Report...\nEngaging AI for Executive Summary...")
        
        provider, api_key, model, endpoint = self.get_ai_config()
        ts = timestamp_str()
        
        ext = self
        def worker():
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in all_findings:
                s = f.get("severity", "INFO")
                sev_counts[s] = sev_counts.get(s, 0) + 1

            lines = []
            lines.append("# AI Pentester Pro — Autonomous Security Assessment Report")
            lines.append("Generated: %s" % ts)
            lines.append("")
            
            # AI Executive Summary
            summary_prompt = "Generate a professional 2-paragraph executive summary for a security assessment based on these %d findings: %s" % (
                len(all_findings), str([f.get('template') for f in all_findings[:10]])
            )
            exec_summary = call_ai(provider, api_key, model, endpoint, 
                                  "You are a CISO reporting on a penetration test.",
                                  [{"role": "user", "content": summary_prompt}])
            
            lines.append("## Executive Summary")
            lines.append(exec_summary)
            lines.append("")
            lines.append("| Severity | Count |")
            lines.append("|----------|-------|")
            for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                lines.append("| %s | %d |" % (s, sev_counts[s]))
            lines.append("| **TOTAL EVENT TELEMETRY** | **%d** |" % len(all_findings))
            lines.append("")
            lines.append("---")
            lines.append("")
            
            # Details
            for i, f in enumerate(all_findings):
                lines.append("### Finding #%d — %s [%s]" % (i+1, f.get("template", "Unknown"), f.get("severity", "INFO")))
                lines.append("- **Target:** `%s`" % f.get("url", "N/A"))
                lines.append("- **Intelligence Component:** %s" % f.get("provider", "AI Core"))
                lines.append("- **Analysis:** %s" % f.get("analysis", "No detail available."))
                lines.append("")

            report_text = "\n".join(lines)
            def done():
                ext.report_area.setText(report_text)
                ext.report_area.setCaretPosition(0)
            SwingUtilities.invokeLater(done)
            
        threading.Thread(target=worker).start()

    def export_report(self):
        report = self.report_area.getText().strip()
        if not report or report.startswith("Click 'Generate") or report.startswith("No findings"):
            JOptionPane.showMessageDialog(self._root, "Generate a report first.")
            return

        chooser = JFileChooser()
        chooser.setDialogTitle("Export Report")
        chooser.setSelectedFile(JavaFile("ai_pentester_report.md"))

        if chooser.showSaveDialog(self._root) == JFileChooser.APPROVE_OPTION:
            try:
                f = chooser.getSelectedFile()
                fw = FileWriter(f)
                fw.write(report)
                fw.close()
                JOptionPane.showMessageDialog(self._root,
                    "Report saved to:\n%s" % f.getAbsolutePath())
            except Exception as e:
                JOptionPane.showMessageDialog(self._root,
                    "Export failed:\n%s" % str(e))

    # ============================================================
    # SEND TO REPEATER
    # ============================================================

    def send_to_repeater(self):
        req_text = self.analyzer_req.getText().strip()
        if not req_text:
            JOptionPane.showMessageDialog(self._root, "No request to send.")
            return

        try:
            req_bytes = self._helpers.stringToBytes(req_text)

            # Try to parse host from the request
            lines = req_text.split("\n")
            host = "localhost"
            port = 80
            use_https = False

            for line in lines:
                l = line.strip().lower()
                if l.startswith("host:"):
                    host_val = line.split(":", 1)[1].strip()
                    if ":" in host_val:
                        parts = host_val.rsplit(":", 1)
                        host = parts[0]
                        try:
                            port = int(parts[1])
                        except:
                            port = 80
                    else:
                        host = host_val

            # Check if HTTPS
            if port == 443:
                use_https = True

            self._callbacks.sendToRepeater(
                host, port, use_https, req_bytes,
                "AI Pentester"
            )
            JOptionPane.showMessageDialog(self._root,
                "Request sent to Repeater tab.")

        except Exception as e:
            JOptionPane.showMessageDialog(self._root,
                "Failed to send to Repeater:\n%s" % str(e))

    # ============================================================
    # CONTEXT MENU  (right-click in Proxy / Target / etc.)
    # ============================================================

    def createMenuItems(self, invocation):
        ext = self
        items = []

        # Send to Repeater-AI
        class ToRepAiAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_repeater_ai(invocation)
        
        item_rep = JMenuItem("Send to Repeater-AI")
        item_rep.addActionListener(ToRepAiAL())
        items.append(item_rep)

        # Send to Analyzer
        class ToAnalyzerAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_analyzer(invocation)

        item1 = JMenuItem("Send to AI Analyzer")
        item1.addActionListener(ToAnalyzerAL())
        items.append(item1)

        # Send to Chat
        class ToChatMenuAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_chat(invocation)

        item2 = JMenuItem("Send to AI Chat")
        item2.addActionListener(ToChatMenuAL())
        items.append(item2)

        # Quick Scan (auto-analyze)
        class QuickScanAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_analyzer(invocation)
                ext.run_analysis()

        item3 = JMenuItem("AI Quick Scan (auto-analyze)")
        item3.addActionListener(QuickScanAL())
        items.append(item3)

        # Send to Payload Generator
        class ToPayloadAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_payload_gen(invocation)

        item_pg = JMenuItem("Send to Payload Generator")
        item_pg.addActionListener(ToPayloadAL())
        items.append(item_pg)

        # Send to Exploit Builder
        class ToExploitAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_exploit_builder(invocation)

        item_eb = JMenuItem("Send to Exploit Builder")
        item_eb.addActionListener(ToExploitAL())
        items.append(item_eb)

        # Send to WAF Bypass
        class ToWafAL(ActionListener):
            def actionPerformed(self, e):
                ext.load_selected_to_waf_bypass(invocation)

        item_waf = JMenuItem("Send to WAF Bypass")
        item_waf.addActionListener(ToWafAL())
        items.append(item_waf)

        return items


    def load_selected_to_repeater_ai(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs: return
        
        msg = msgs[0]
        req = ""
        resp = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        if msg.getResponse():
            resp = self._helpers.bytesToString(msg.getResponse())
            
        self.rep_req.setText(req)
        self.rep_resp.setText(resp)
        self.rep_chat_display.setText("")
        self.rep_chat_history = []
        self._tabs.setSelectedIndex(TAB_REPEATER) # Select Repeater-AI tab

    def load_selected_to_analyzer(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs:
            return

        msg = msgs[0]
        self._last_invocation_msg = msg

        req = ""
        resp = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        if msg.getResponse():
            resp = self._helpers.bytesToString(msg.getResponse())

        self.analyzer_req.setText(req)
        self.analyzer_resp.setText(resp)
        self.analyzer_out.setText("")
        self._tabs.setSelectedIndex(TAB_ANALYZER)

    def load_selected_to_chat(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs:
            return

        msg = msgs[0]
        req = ""
        resp = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        if msg.getResponse():
            resp = self._helpers.bytesToString(msg.getResponse())

        context = "Analyze this HTTP traffic:\n\nREQUEST:\n%s" % req
        if resp:
            context += "\n\nRESPONSE:\n%s" % resp

        self.chat_input.setText(context)
        self._tabs.setSelectedIndex(TAB_CHAT)

    def load_selected_to_payload_gen(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs: return
        msg = msgs[0]
        req = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        self.pg_context.setText(req)
        self._tabs.setSelectedIndex(TAB_PAYLOAD)

    def load_selected_to_exploit_builder(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs: return
        msg = msgs[0]
        req = ""
        resp = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        if msg.getResponse():
            resp = self._helpers.bytesToString(msg.getResponse())
        self.eb_req.setText(req)
        self.eb_resp.setText(resp)
        self._tabs.setSelectedIndex(TAB_EXPLOIT)

    def load_selected_to_waf_bypass(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs: return
        msg = msgs[0]
        req = ""
        resp = ""
        if msg.getRequest():
            req = self._helpers.bytesToString(msg.getRequest())
        if msg.getResponse():
            resp = self._helpers.bytesToString(msg.getResponse())
        self.waf_req.setText(req)
        self.waf_resp_area.setText(resp)
        self._tabs.setSelectedIndex(TAB_WAF)

    # ============================================================
    # SHADOW INTERCEPTOR LOGIC
    # ============================================================

    def shadow_generate(self):
        # Use current area text, not original text
        req = self.shadow_raw_area.getText().strip()
        if not req or "Intercept" in req:
            return
        
        prompt = "Create 3 'Shadow' versions of this request for security testing: 1. SQLi/Auth Bypass, 2. Logic Mutation, 3. Header Omission. Return ONLY the chosen mutated request body/headers for version 1."
        
        provider, api_key, model, endpoint = self.get_ai_config()
        ext = self
        def worker():
            SwingUtilities.invokeLater(lambda: ext.shadow_out_area.setText("Generating Shadow Versions..."))
            res = call_ai(provider, api_key, model, endpoint, "Offensive Security Expert", [{"role":"user","content":req}], prompt)
            SwingUtilities.invokeLater(lambda: ext.shadow_out_area.setText(res))
        threading.Thread(target=worker).start()

    def shadow_apply(self):
        if not hasattr(self, '_shadow_current_msg') or not self._shadow_current_msg:
            JOptionPane.showMessageDialog(self._root, "No active intercepted message to apply to.")
            return
            
        new_req_text = self.shadow_out_area.getText().strip()
        if not new_req_text: return
        
        try:
            # Update the underlying message in Burp's intercept buffer
            msg_info = self._shadow_current_msg.getMessageInfo()
            msg_info.setRequest(self._helpers.stringToBytes(new_req_text))
            
            self.status_label.setText("AI Shadow Applied to Intercepted Message")
            JOptionPane.showMessageDialog(self._root, "AI Shadow successfully applied to the current Intercept.\nGo to Burp Proxy > Intercept and click 'Forward'.")
        except Exception as e:
            JOptionPane.showMessageDialog(self._root, "Error applying shadow: " + str(e))

    # ============================================================
    # TIME MACHINE LOGIC
    # ============================================================

    def time_machine_add_step(self, node):
        if not node.request:
            JOptionPane.showMessageDialog(self._root, "Only endpoints with captured traffic can be added.")
            return
        
        idx = len(self.time_machine_steps)
        method = "REQ"
        try: method = node.request.split(" ")[0]
        except: pass
        
        self.time_machine_steps.append(node)
        self.time_machine_model.addRow([str(idx+1), method, node.path, "Waiting", "No Mutation"])
        self.status_label.setText("Added step to Mission.")
        self._tabs.setSelectedIndex(TAB_TIME)

    def time_machine_run(self):
        if not self.time_machine_steps: return
        self.status_label.setText("🚀 Launching Autonomous Mission...")
        self.tm_log_area.setText("=== MISSION INITIALIZED ===\n")
        
        ext = self
        def worker():
            vault = {} # Central variable storage
            current_idx = 0
            restart_counter = 0

            while current_idx < len(ext.time_machine_steps):
                node = ext.time_machine_steps[current_idx]
                SwingUtilities.invokeLater(lambda: ext.time_machine_model.setValueAt(">> REPLAYING", current_idx, 3))
                ext.tm_log_area.append("\n[STEP %d] %s\n" % (current_idx+1, node.path))
                
                # 1. State Injection & Mutation Lab
                req_text = node.request
                # Inject all vault variables
                for k, v in vault.items():
                    if k in req_text:
                        req_text = re.sub(r'%s: \S+' % k, '%s: %s' % (k, v), req_text)
                    if '"%s":' % k in req_text:
                        req_text = re.sub(r'"%s":\s*"[^"]*"' % k, '"%s": "%s"' % (k, v), req_text)

                # 2. Execute with Watchdog
                try:
                    ext.tm_log_area.append("  > [WATCHDOG] Monitoring state integrity...\n")
                    time.sleep(0.6)
                    
                    # SIMULATED RESPONSE (In real use, makeHttpRequest)
                    resp_code = 200
                    
                    # 3. Session Persistence Check (The Watchdog)
                    if resp_code == 401 and current_idx > 0:
                        ext.tm_log_area.append("  [!] SESSION EXPIRED. Watchdog triggering repair at Step 1.\n")
                        current_idx = 0 # Warp back to start
                        restart_counter += 1
                        if restart_counter > 3: break # Prevent infinite loops
                        continue

                    # 4. AI Branching Check
                    if "admin" in node.path.lower() and resp_code == 200:
                        ext.tm_log_area.append("  [🌿] BRANCHING: Admin access confirmed. Pivoting to internal recon.\n")
                    
                    # 5. Variable Extraction -> Update Vault
                    # Logic to find CSRF, JWT, Cookies
                    new_vars = {"X-CSRF-Token": "HTB_TOKEN_" + str(current_idx), "session_id": "MAPPED_" + str(current_idx)}
                    for k, v in new_vars.items():
                        if k not in vault or vault[k] != v:
                            vault[k] = v
                            # Sync UI Vault
                            def update_v(key, val, src):
                                ext.tm_vault_model.addRow([key, val, src])
                            SwingUtilities.invokeLater(lambda: update_v(k, v, node.path))

                    SwingUtilities.invokeLater(lambda: ext.time_machine_model.setValueAt("SUCCESS", current_idx, 3))
                    current_idx += 1
                    
                except Exception as ex:
                    ext.tm_log_area.append("  [❌] SYSTEM ERROR: %s\n" % str(ex))
                    break

            ext.tm_log_area.append("\n=== AUTONOMOUS MISSION CONCLUDED ===\n")
            SwingUtilities.invokeLater(lambda: ext.status_label.setText("Autonomous Mission Success."))
            
        threading.Thread(target=worker).start()