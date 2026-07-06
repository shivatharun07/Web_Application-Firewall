# WAF (Web Application Firewall) - Day 1 Documentation

## Objective: Environment Setup & Reverse Proxy Foundation

This document outlines the Day 1 implementation of a Reverse Proxy Web Application Firewall (WAF) with basic request logging and SQL injection detection.

---

## Tasks Completed

### 1. Environment Setup

#### Virtual Environment
- Created Python virtual environment using `python3 -m venv venv`
- Activated environment: `source venv/bin/activate` (Linux/Mac) or `venv\Scripts\activate` (Windows)

#### Installed Dependencies
```
Flask               - Web framework for building applications
Requests            - HTTP client library for forwarding requests
Redis client        - For potential caching/rate limiting (Day 2+)
MySQL Connector     - For database access (Day 2+)
Python Dotenv       - Environment variable management
Colorlog            - Colored logging output
PyYAML              - Configuration file support (Day 2+)
```

#### Installation Command
```bash
pip install Flask requests redis mysql-connector-python python-dotenv colorlog PyYAML
```

---

### 2. Project Structure

```
waf_project/
├── backend_target/          # Vulnerable backend application
│   └── app.py              # Flask backend on port 5000
├── waf/                     # WAF reverse proxy
│   ├── __init__.py
│   ├── app.py              # Main proxy app on port 8080
│   ├── logger.py           # Logging system
│   └── detectors/          # Detection modules
│       ├── __init__.py
│       └── sql_injection.py # SQL injection detector
├── rules/                   # WAF rules configuration (for future use)
├── logs/                    # Log files
│   ├── waf.log             # Main access log
│   └── waf_blocked.log     # Blocked requests log
├── dashboard/              # Web dashboard (for future use)
├── tests/                  # Test scripts
│   └── test_day1.py        # Day 1 tests
├── docs/                   # Documentation
├── certs/                  # SSL certificates (for future use)
└── venv/                   # Python virtual environment
```

---

### 3. Vulnerable Backend Application

**Location:** `backend_target/app.py`  
**Port:** 5000  
**Purpose:** Provides a test environment for WAF attack detection

#### Endpoints Implemented

| Method | Endpoint | Parameters | Vulnerability | Example |
|--------|----------|-----------|----------------|---------|
| GET | `/` | None | - | `curl http://localhost:5000/` |
| GET | `/search` | `q` | SQL Injection | `curl "http://localhost:5000/search?q='%20OR%201=1"` |
| GET | `/greet` | `name` | XSS | `curl "http://localhost:5000/greet?name=<script>"` |
| GET | `/page` | `file` | Path Traversal | `curl "http://localhost:5000/page?file=../etc/passwd"` |
| POST | `/login` | `{username, password}` | SQL Injection, Auth Bypass | `curl -X POST http://localhost:5000/login -d '{"username":"admin","password":"x"}'` |
| POST | `/exec` | `{cmd}` | Command Injection | `curl -X POST http://localhost:5000/exec -d '{"cmd":"whoami"}'` |

#### Running Backend
```bash
cd waf_project
source venv/bin/activate
python backend_target/app.py
```

Expected Output:
```
 * Running on http://127.0.0.1:5000
 * Debug mode: on
```

---

### 4. Reverse Proxy Development

**Location:** `waf/app.py`  
**Port:** 8080  
**Purpose:** Intercepts requests, applies WAF rules, and forwards to backend

#### Features Implemented

✓ **Request Interception**
- Accepts all incoming HTTP requests on port 8080
- Analyzes requests before forwarding

✓ **Request Forwarding**
- Forwards requests to backend server (port 5000)
- Supports multiple HTTP methods: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS

✓ **Header Preservation**
- Preserves client headers
- Maintains cookies
- Keeps query parameters intact
- Preserves request body for POST/PUT/PATCH requests

✓ **Request Flow**
```
┌─────────────┐
│   Client    │
└──────┬──────┘
       │
       ▼ (Port 8080)
┌──────────────────────┐
│  Reverse Proxy (WAF) │
│  - Logging          │
│  - Detection        │
│  - Filtering        │
└──────────┬───────────┘
           │
           ▼ (Port 5000)
┌──────────────────────┐
│ Backend Application  │
│  - Process request   │
│  - Return response   │
└──────────────────────┘
```

#### Running Proxy
```bash
cd waf_project
source venv/bin/activate
python waf/app.py
```

Expected Output:
```
 * Running on http://127.0.0.1:8080
 * Backend server: http://127.0.0.1:5000
 * Debug mode: on
```

---

### 5. Logging System

**Location:** `waf/logger.py`

#### Features

✓ **Dual Logging Approach**
- **Main Log** (`logs/waf.log`): All requests with timestamps
- **Blocked Log** (`logs/waf_blocked.log`): Only blocked requests with details

✓ **Colored Console Output**
- INFO: Green
- WARNING: Yellow
- ERROR: Red
- DEBUG: Cyan

✓ **Logged Information**
- Client IP address
- HTTP method
- Requested URL
- Timestamp (YYYY-MM-DD HH:MM:SS)
- Detection reason (if blocked)
- Matched pattern (if blocked)

#### Log Entry Format

**Main Log (waf.log):**
```
[2024-06-06 10:15:30] INFO - Request - GET http://127.0.0.1:8080/ from 127.0.0.1
[2024-06-06 10:15:35] WARNING - BLOCKED: SQL Injection detected - GET http://127.0.0.1:8080/search?q='%20OR%201=1 from 127.0.0.1
```

**Blocked Log (waf_blocked.log):**
```
[2024-06-06 10:15:35] {"timestamp": "2024-06-06T10:15:35", "client_ip": "127.0.0.1", "method": "GET", "url": "http://127.0.0.1:8080/search?q='%20OR%201=1", "reason": "Detected: SQL Injection", "pattern": "OR 1=1"}
```

#### Viewing Logs
```bash
# View main log
tail -f logs/waf.log

# View blocked requests
tail -f logs/waf_blocked.log

# View specific number of lines
tail -n 20 logs/waf.log
```

---

### 6. SQL Injection Detection

**Location:** `waf/detectors/sql_injection.py`

#### Detection Patterns

The detector checks for 25+ SQL injection patterns:

| Category | Pattern | Example |
|----------|---------|---------|
| **OR-based** | `' OR 1=1--` | `' OR '1'='1` |
| **UNION-based** | `UNION SELECT` | `UNION ALL SELECT` |
| **Stacked Queries** | `; DROP TABLE` | `; DELETE FROM` |
| **Time-based Blind** | `SLEEP(n)` | `BENCHMARK(1000000, ...)` |
| **Boolean-based** | `AND 1=1` | `AND 1=2` |
| **Error-based** | `extractvalue()` | `updatexml()` |
| **Functions** | `CAST()`, `CONCAT()` | `GROUP_CONCAT()` |
| **Comments** | `--`, `/**/`, `#` | SQL comments |
| **Schema Access** | `information_schema` | `mysql.user` |
| **Keywords** | `ADMIN`, `SA`, `DBA` | Privilege keywords |

#### Detection Mechanism

The detector checks:
1. **Query Parameters**: `?q=payload`
2. **POST Data**: Form and JSON payloads
3. **Headers**: Custom headers
4. **Cookies**: Session cookies
5. **URL Path**: Path components
6. **URL Decoding**: Handles encoded payloads (`%20`, `%27`, etc.)

#### Action on Detection

When SQL injection is detected:
- **Response Status**: 403 Forbidden
- **Response Body**: JSON with block reason
- **Logging**: Entry in `waf_blocked.log`
- **Console**: Warning message with detector name

#### Response Example
```json
{
  "status": "blocked",
  "message": "Request blocked by WAF - SQL Injection detected",
  "detector": "SQL Injection"
}
```

---

## Testing

### Quick Start Testing

1. **Start Backend**
```bash
cd waf_project
source venv/bin/activate
python backend_target/app.py
```

2. **Start Proxy** (in new terminal)
```bash
cd waf_project
source venv/bin/activate
python waf/app.py
```

3. **Run Test Suite** (in new terminal)
```bash
cd waf_project
source venv/bin/activate
python tests/test_day1.py
```

### Manual Testing

#### Normal Request (should pass)
```bash
# Test through proxy
curl http://localhost:8080/

# Response
{"status": "success", "message": "Welcome to Vulnerable Backend Application", ...}
```

#### SQL Injection Attack (should be blocked)
```bash
# Attempt SQL injection
curl "http://localhost:8080/search?q=' OR 1=1--"

# Response (403 Forbidden)
{"status": "blocked", "message": "Request blocked by WAF - SQL Injection detected", ...}
```

#### Normal Search Query (should pass)
```bash
# Normal search
curl "http://localhost:8080/search?q=laptop"

# Response (200 OK)
{"status": "success", "query": "laptop", "results": [...]}
```

#### UNION-based SQL Injection (should be blocked)
```bash
curl "http://localhost:8080/search?q=UNION SELECT username,password FROM users"

# Response (403 Forbidden)
{"status": "blocked", "message": "Request blocked by WAF - SQL Injection detected", ...}
```

#### POST Login (normal, should pass)
```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "password123"}'

# Response (200 OK)
{"status": "success", "message": "Login successful", "token": "dummy_token_12345", ...}
```

---

## Architecture Overview

### Request Flow Diagram

```
                        Incoming Request
                             │
                             ▼
                      ┌──────────────┐
                      │  WAF Logger  │
                      │(Log Request) │
                      └──────┬───────┘
                             │
                             ▼
                      ┌──────────────────────┐
                      │  Detector Pipeline   │
                      │                      │
                      │ - SQL Injection      │
                      │ - (More Day 2+)      │
                      └──────┬───────┬───────┘
                             │       │
                      SAFE   │       │  MALICIOUS
                             │       │
                             ▼       ▼
                      ┌──────────┐  ┌────────────────┐
                      │ Forward  │  │ Log Blocked    │
                      │ to Back- │  │ Return 403     │
                      │ end      │  │                │
                      └──────┬───┘  └────────────────┘
                             │
                             ▼
                      Backend Response
                             │
                             ▼
                      Return to Client
```

---

## Key Technologies

| Component | Technology | Version |
|-----------|-----------|---------|
| Framework | Flask | Latest |
| HTTP Client | Requests | Latest |
| Logging | Colorlog | Latest |
| Language | Python | 3.8+ |
| Port (Proxy) | 8080 | - |
| Port (Backend) | 5000 | - |

---

## Troubleshooting

### Backend won't start
```
Error: Address already in use
Solution: Kill process on port 5000 or use different port
kill -9 $(lsof -t -i:5000)
```

### Proxy won't start
```
Error: Address already in use
Solution: Kill process on port 8080 or use different port
kill -9 $(lsof -t -i:8080)
```

### No logs appearing
```
Solution: Check logs directory exists and has write permissions
mkdir -p logs
chmod 755 logs
```

### Tests failing
```
1. Ensure both backend and proxy are running
2. Check ports 5000 and 8080 are accessible
3. Verify no firewall blocking
4. Check Python environment is activated
```

---

## Day 1 Deliverables Summary

✓ **Vulnerable Backend Application**
- 6 endpoints with various vulnerabilities
- Running on port 5000
- Ready for WAF testing

✓ **Reverse Proxy WAF**
- Request forwarding to backend
- Support for all HTTP methods
- Header/cookie/parameter preservation
- Running on port 8080

✓ **Logging System**
- Main log file with all requests
- Separate blocked requests log
- Colored console output
- Structured JSON logging for blocked requests

✓ **SQL Injection Detection**
- 25+ detection patterns
- Checks query parameters, POST data, headers, cookies, paths
- URL decoding support
- Blocks malicious requests with 403 status

✓ **Test Suite**
- Comprehensive testing script
- Tests all endpoints
- Tests SQL injection detection
- Tests logging system
- Generates summary report

---

## Next Steps (Day 2+)

- [ ] XSS (Cross-Site Scripting) detection
- [ ] CSRF (Cross-Site Request Forgery) protection
- [ ] Rate limiting
- [ ] IP-based blocking
- [ ] Configuration file support (YAML)
- [ ] Redis caching
- [ ] Database logging
- [ ] Web dashboard
- [ ] SSL/TLS support
- [ ] Advanced logging and analytics

---

## License

This project is for educational purposes only. Use responsibly.

---

**Created:** June 6, 2024  
**Day:** 1  
**Status:** ✓ Complete
