# envguard-cli

![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18-339933?style=flat-square&logo=node.js&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-E6002A?style=flat-square)

Zero-dependency `.env` **schema validator**, **secret leak scanner**, and **`.env.example` syncer** built for modern backend teams & CI/CD pipelines.

## Features

- **Strict Schema Validation (`check`)** — validate `required`, `type` (`port`, `url`, `email`, `integer`, `number`, `boolean`, `json`), `enum`, `minLength`, and regex `pattern`.
- **Secret Leak Detection (`scan`)** — catch accidentally committed AWS keys, GitHub tokens, Stripe live keys, OpenAI keys, JWTs, private key blocks, and database credentials.
- **Example Sync & Diff (`diff` / `gen`)** — verify `.env` stays aligned with `.env.example`, or generate sanitized templates automatically.
- **CI-Ready JSON Output (`--json`)** — non-zero exit codes for GitHub Actions / GitLab CI gates.

## Quick Start

```bash
git clone https://github.com/Indra-Setya/envguard-cli.git
cd envguard-cli
npm test

# Validate .env against schema
node bin/envguard.js check --env .env --schema env.schema.json

# Scan for hardcoded secrets
node bin/envguard.js scan --env .env.example

# Diff .env vs .env.example
node bin/envguard.js diff --env .env --example .env.example

# Generate sanitized .env.example
node bin/envguard.js gen --env .env --out .env.example
```

## Example `env.schema.json`

```json
{
  "APP_ENV": { "required": true, "enum": ["development", "staging", "production"] },
  "PORT": { "required": true, "type": "port" },
  "DATABASE_URL": { "required": true, "type": "url" },
  "JWT_SECRET": { "required": true, "minLength": 32 }
}
```

## License

MIT © 2026 Indra Setya Ari Irawan
