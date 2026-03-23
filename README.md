# Red Passkey Auth Demo

Clean sample website for this flow:

1. Normal signup / signin
2. Then enable passkey (fingerprint / Face ID)
3. Backend issues a secure session cookie after successful login

## What's included

- Similar premium auth UI
- Sign In / Sign Up switch animation
- Sample Node.js + Express backend
- WebAuthn / Passkey registration and authentication endpoints
- In-memory demo database
- Cookie based session sample

## Run locally

```bash
npm install
npm start
```

Then open:

```bash
http://localhost:3000
```

## Important notes

- This is a **sample/demo project**.
- For real production use, switch to:
  - HTTPS
  - real database
  - secure cookies
  - proper user/session storage
  - CSRF protection
  - rate limiting
  - password hashing with bcrypt/argon2 instead of simple SHA-256
- Some browsers require stronger security context for full passkey support.
- On localhost, passkeys usually work for testing, but device/browser behavior can differ.

## Suggested production stack

- Frontend: HTML/CSS/JS or React/Next.js
- Backend: Node.js / Express / Nest / Next API
- DB: PostgreSQL / MongoDB
- Session store: Redis
- Passkey library: `@simplewebauthn/server`

