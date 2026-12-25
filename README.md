# ShieldPay — payment application security lab

A local, fictional merchant dashboard for practising application security and DevSecOps. The React interface and Express API simulate customer records, test cards and payment transactions using SQLite. No payment processor, real funds, production customer data or live deployment is involved.

**For security education only. Do not expose this service to the internet or enter real card data.** This is not a PCI DSS assessment or a production-ready payment system.

[![ShieldPay security checks](https://github.com/ApacheSBC/shield-pay-dashboard/actions/workflows/shieldpay.yml/badge.svg)](https://github.com/ApacheSBC/shield-pay-dashboard/actions/workflows/shieldpay.yml)

## Run locally

Requires Node.js 22, npm, and a working native build toolchain if prebuilt SQLite/bcrypt binaries are unavailable.

```bash
cd shieldpay
npm ci
node scripts/init-demo-env.mjs
npm run dev
```

Open http://127.0.0.1:8788. Seeded synthetic merchant login: `merchant@demo.com` / `Demo1234!`. The local setup script generates random encryption, signing and session keys and admin credentials in an ignored `.env` file; it never overwrites an existing file. Leave outbound webhooks disabled.

## Architecture

```mermaid
flowchart LR
    B[React browser] -->|Loopback HTTP / session cookie| A[Express API]
    A --> V[Input validation and authentication]
    V --> R[Merchant ownership and admin role gates]
    R --> D[(Local SQLite)]
    R --> C[AES-GCM card field encryption]
    C --> D
    A --> L[Sanitized logs]
    W[Synthetic webhook sender] -->|Token and HMAC signature| A
    R -. disabled by default .-> O[Optional external lab webhook]
```

## Implemented controls

- RS256 access tokens, server-side sessions, refresh-token rotation and bcrypt password hashes.
- Merchant ownership checks and admin role checks at API endpoints.
- Bound SQL parameters, Zod request validation, masked card responses and exports.
- AES-256-GCM field encryption for synthetic card values; this is not full-database encryption.
- Authentication throttling, password-reset token verification, impersonation step-up and audit records.
- Security headers, origin restrictions, sanitized error responses and optional redacted logging.
- Webhook destination validation and inbound HMAC verification; outbound delivery is disabled by default.

## Verify

```bash
npm run security:check-safe-errors
npm run test:security
npm run build
npm audit --audit-level=high
```

Run these commands from `shieldpay/`. The suite includes source-level checks, helper tests and local HTTP integration tests with an isolated temporary database and randomly generated session/signing keys. The workflow runs on pull requests and main, and blocks high and critical dependency advisories and publishes verification logs as short-lived artifacts. See [Actions](https://github.com/ApacheSBC/shield-pay-dashboard/actions) for actual results; a passing test is evidence for its tested behaviour, not a penetration test or certification.

## Security scope and limitations

See [security scope and threat model](docs/security-scope.md). The [original lab instructions](shieldpay/SECURITY-LAB.md) remain available for course context; this portfolio maintenance work is separate from any course submission or claim of instructor approval.

The project demonstrates application security, secure development, security regression testing and CI evidence for AppSec, DevSecOps and security engineering interviews.
