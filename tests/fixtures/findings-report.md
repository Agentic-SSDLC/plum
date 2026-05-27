# Findings Report

### SQL Injection in Login

The login endpoint at `/api/v1/login` is vulnerable to SQL injection attacks.
User-supplied input is concatenated directly into the query without parameterization.

A common exploit payload for this type of injection is `' OR 1=1--`.
An attacker can inject arbitrary SQL to bypass authentication controls.

The following attack demonstrates the vulnerability:

```bash
curl -X POST https://target.example.com/api/v1/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin'\'' OR 1=1--", "password": "x"}'
```

This payload bypasses the login check and returns an admin session token.

---

### CORS Misconfiguration

The application reflects arbitrary `Origin` headers without validation.
This allows an attacker to exploit cross-origin access from any domain.

An attack page can read authenticated responses by setting `credentials: include`.

```bash
curl -X GET https://target.example.com/api/v1/users \
  -H "Origin: https://evil.com"
```

The response includes `Access-Control-Allow-Origin: https://evil.com` with credentials.

---

### Missing Rate Limiting

Authentication endpoints do not enforce rate limiting.
No `429 Too Many Requests` response is returned after repeated attempts.
