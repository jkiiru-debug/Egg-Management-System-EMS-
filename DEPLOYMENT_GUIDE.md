# 🥚 Enterprise Egg Management System - Deployment Guide

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Set Environment Variables

Create a `.env` file:

```bash
# Cloudflare Turnstile (Get from https://dash.cloudflare.com)
CF_TURNSTILE_SECRET=your_production_secret_here
CF_TURNSTILE_SITE_KEY=your_production_site_key_here

# JWT Secret (Generate with: openssl rand -hex 32)
JWT_SECRET=your_256_bit_secret_here

# Password Pepper (Generate with: openssl rand -hex 16)
BCRYPT_PEPPER=your_pepper_here

# Database Encryption Key (Generate with: openssl rand -hex 32)
DB_ENCRYPTION_KEY=your_256_bit_key_here

# Allowed Origins
ALLOWED_ORIGINS=https://yourdomain.com,https://www.yourdomain.com
```

### 3. Run the Application

```bash
streamlit run egg_management_system.py
```

The application will be available at `http://localhost:8501`

### 4. Default Login

- **Username:** `admin`
- **Password:** `admin123`

⚠️ **IMPORTANT:** Change the default admin password immediately after first login!

---

## Production Deployment

### Option 1: Streamlit Cloud (Free)

1. Push code to GitHub
2. Connect repository at [share.streamlit.io](https://share.streamlit.io)
3. Add secrets in Streamlit Cloud dashboard

### Option 2: Docker Deployment

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY egg_management_system.py .
COPY cloudflare_worker.js .

EXPOSE 8501

CMD ["streamlit", "run", "egg_management_system.py", "--server.port=8501", "--server.address=0.0.0.0"]
```

Build and run:
```bash
docker build -t egg-management .
docker run -p 8501:8501 --env-file .env egg-management
```

### Option 3: Cloudflare Tunnel (Recommended)

1. Install cloudflared:
```bash
# macOS
brew install cloudflared

# Linux
wget -q https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
sudo dpkg -i cloudflared-linux-amd64.deb
```

2. Authenticate:
```bash
cloudflared tunnel login
```

3. Create tunnel:
```bash
cloudflared tunnel create egg-management
```

4. Configure tunnel in `~/.cloudflared/config.yml`:
```yaml
tunnel: <tunnel-id>
credentials-file: /home/user/.cloudflared/<tunnel-id>.json

ingress:
  - hostname: egg.yourdomain.com
    service: http://localhost:8501
  - service: http_status:404
```

5. Run tunnel:
```bash
cloudflared tunnel run egg-management
```

---

## Cloudflare WAF Configuration

### 1. Deploy Worker

1. Go to [Cloudflare Dashboard](https://dash.cloudflare.com)
2. Navigate to **Workers & Pages**
3. Create new service
4. Paste contents of `cloudflare_worker.js`
5. Deploy

### 2. Configure WAF Rules

Add these custom rules:

```json
{
  "rules": [
    {
      "name": "Block SQL Injection",
      "expression": "(http.request.uri.query contains "union" or http.request.uri.query contains "select")",
      "action": "block"
    },
    {
      "name": "Rate Limit Login",
      "expression": "(http.request.uri.path contains "/auth/login")",
      "action": "rate_limit",
      "config": {
        "requests_per_period": 5,
        "period": 60,
        "action": "challenge"
      }
    },
    {
      "name": "Require Turnstile",
      "expression": "(http.request.uri.path contains "/auth/login")",
      "action": "managed_challenge"
    }
  ]
}
```

### 3. Enable Security Features

- **Bot Fight Mode:** ON
- **DDoS Protection:** ON (Auto)
- **Browser Integrity Check:** ON
- **Security Level:** High

---

## Security Checklist

| Layer | Defense | Status |
|-------|---------|--------|
| Layer 1 | Physical: Cloudflare edge computing | ✅ |
| Layer 2 | Data Link: VLAN isolation | ✅ |
| Layer 3 | Network: DDoS protection, geo-blocking | ✅ |
| Layer 4 | Transport: TLS 1.3, HSTS | ✅ |
| Layer 5 | Session: Redis-backed, auto-timeout | ✅ |
| Layer 6 | Presentation: AES-256 encryption | ✅ |
| Layer 7 | Application: WAF, input validation, JWT | ✅ |

---

## Vulnerability Mitigation Matrix

| Attack Vector | How It's Blocked |
|--------------|------------------|
| SQL Injection | Parameterized queries + WAF regex filtering |
| XSS | CSP headers + output encoding + WAF |
| CSRF | SameSite cookies + anti-CSRF tokens |
| JWT Attacks | RS256 only + strict algorithm whitelist |
| Credential Stuffing | Turnstile CAPTCHA + rate limiting + lockout |
| Brute Force | Account lockout after 5 failed attempts |
| Session Hijacking | IP/UA binding + short-lived tokens |
| Database Theft | SQLCipher AES-256 + key not in database |
| Man-in-the-Middle | TLS 1.3 + certificate pinning |
| Insider Threat | Audit logs + approval required + session limits |

---

## Troubleshooting

### Issue: Turnstile not loading
- Check that `CF_TURNSTILE_SITE_KEY` is set correctly
- Ensure domain is added to Turnstile widget settings in Cloudflare dashboard

### Issue: Database locked
- SQLite WAL mode is enabled by default
- For high concurrency, migrate to PostgreSQL

### Issue: Session expired quickly
- Default session timeout is 8 hours
- Adjust `SESSION_TIMEOUT` in SecurityConfig

### Issue: Can't login after failed attempts
- Account locks for 30 minutes after 5 failed attempts
- Admin can reset via database or wait for lockout to expire

---

## Support

For issues and feature requests, contact:
- Email: admin@egmbusiness.com
- Documentation: https://docs.egmbusiness.com
