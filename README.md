# NetworkAuthority API

Secure API for NetworkAuthority DNS accounts, profiles, device management, and resolver configuration.

## Status

Early foundation (v0.1.0). This repository currently provides a small HTTP server and health endpoint. Account, profile, and device workflows are not implemented yet.

## Requirements

- Go 1.24+

## Run locally

```sh
go run ./cmd/api
```

The server listens on `:8080` by default. Set `NETWORKAUTHORITY_API_ADDR` to change the listen address.

## Health check

```sh
curl http://localhost:8080/health
```

Expected response:

```json
{"status":"ok","application":"NetworkAuthority API","version":"0.1.0"}
```

## Planned API foundation

- Versioned REST endpoints under `/v1`
- Account registration and session management
- DNS profile CRUD and resolver settings
- Device enrollment and profile association
- Input validation, structured errors, rate limiting, and audit events
- JSON-backed development storage, with a documented migration path
- OpenAPI contract, automated tests, and CI

## Security principles

- Never commit credentials, tokens, or private keys.
- Passwords must be stored using a purpose-built password hashing algorithm.
- Authentication tokens must be random, scoped, and revocable.
- Production deployments must use HTTPS and secure secret configuration.
