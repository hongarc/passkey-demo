# Everfit Passkey Login — Flow

## Overview

Passkey is an **additive** login method. Users first have email+password, then optionally set up passkey (Face ID / Touch ID / PIN) for faster login.

## Database

```
┌─────────────┐     ┌──────────────────┐     ┌──────────────┐
│   users      │     │   credentials    │     │   sessions   │
├─────────────┤     ├──────────────────┤     ├──────────────┤
│ id          │◄──┐ │ credentialId (PK)│     │ token (PK)   │
│ email       │   ├─│ userId           │     │ userId       │
│ password    │   │ │ publicKey        │     │ credentialId │
│ createdAt   │   │ │ deviceName       │     │ loginMethod  │
└─────────────┘   │ │ lastUsedAt       │     │ deviceId     │
                  │ │ createdAt        │     │ expiresAt    │
                  │ └──────────────────┘     └──────────────┘
                  │
                  │  ┌──────────────────┐     ┌──────────────────┐
                  │  │ prompt_dismissals│     │  login_activity   │
                  │  ├──────────────────┤     ├──────────────────┤
                  ├──│ userId           │     │ id               │
                  ├──│ deviceId         │     │ userId           │
                  │  │ count            │     │ method           │
                  │  └──────────────────┘     │ success          │
                  │                           │ deviceId         │
                  │  ┌──────────────────┐     │ credentialId     │
                  │  │   challenges     │     │ detail           │
                  │  ├──────────────────┤     │ createdAt        │
                  │  │ key (PK)         │     └──────────────────┘
                  │  │ challenge        │
                  │  │ expiresAt        │
                  │  └──────────────────┘
```

## Flow 1: Password Login

```
Client                              Server
  │                                    │
  │── POST /auth/login ───────────────>│
  │   { email, password, deviceId }    │
  │                                    │── Verify password
  │<── { token, loginMethod: "password" }
  │                                    │
```

## Flow 2: Passkey Registration (requires active session)

```
Client                              Server                     Device OS
  │                                    │                          │
  │── POST /passkey/register/options ─>│                          │
  │   (Bearer token)                   │── Generate challenge     │
  │<── { challenge, rp, user,          │                          │
  │      existingCredentials }         │                          │
  │                                    │                          │
  │── navigator.credentials.create() ─────────────────────────>  │
  │                                    │              Biometric scan
  │                                    │              Generate keypair
  │                                    │              Sign challenge
  │<──────────────────── { publicKey, credentialId, signature }   │
  │                                    │                          │
  │── POST /passkey/register/verify ──>│                          │
  │   { publicKey, credentialId,       │── Verify signature       │
  │     signature, deviceName }        │── Store credential       │
  │<── { success, totalCredentials }   │                          │
  │                                    │                          │
```

## Flow 3: Passkey Login

```
Client                              Server                     Device OS
  │                                    │                          │
  │── POST /passkey/login/options ────>│                          │
  │   { userId }                       │── Generate challenge     │
  │<── { challenge, rpId,              │── Find all credentials   │
  │      allowCredentials: [           │                          │
  │        { credentialId, deviceName },│                         │
  │        { credentialId, deviceName } │                         │
  │      ] }                           │                          │
  │                                    │                          │
  │── navigator.credentials.get() ────────────────────────────>  │
  │                                    │   Match credentialIds    │
  │                                    │   against local keychain │
  │                                    │   Show passkey picker    │
  │                                    │   Biometric scan         │
  │                                    │   Sign challenge         │
  │<──────────────────── { credentialId, signature }              │
  │                                    │                          │
  │── POST /passkey/login/verify ─────>│                          │
  │   { userId, credentialId,          │── Look up public key     │
  │     signature, deviceId }          │   by credentialId        │
  │                                    │── Verify signature       │
  │                                    │── Update lastUsedAt      │
  │<── { token, loginMethod: "passkey",│── Create session         │
  │      device }                      │                          │
  │                                    │                          │
```

## Flow 4: Post-Login Prompt

```
Client                              Server
  │                                    │
  │── GET /passkey/should-prompt ─────>│
  │   ?deviceId=X&supportsPasskeys=true│
  │                                    │── Check dismissal count
  │                                    │── Check existing passkeys
  │<── { shouldPrompt: true/false,     │
  │      reason }                      │
  │                                    │
  │  (if user taps "Not now")          │
  │── POST /passkey/dismiss-prompt ───>│
  │   { deviceId }                     │── Increment counter
  │<── { dismissCount, maxDismissals } │   (max 3 then stop)
  │                                    │
```

## Flow 5: Passkey Management (Settings)

```
Client                              Server
  │                                    │
  │── GET /passkey/list ──────────────>│
  │<── [                               │
  │     { credentialId, deviceName,    │
  │       createdAt, lastUsedAt },     │
  │     ...                            │
  │   ]                                │
  │                                    │
  │── POST /passkey/remove ───────────>│
  │   { credentialId, password }       │── Verify password
  │                                    │── Delete credential
  │                                    │── (sessions NOT killed)
  │<── { success, remainingCredentials }│
  │                                    │
```

## Replay Attack Protection

Each challenge is:
1. **One-time use** — deleted from DB after verification
2. **Time-limited** — expires after 60 seconds
3. **Domain-bound** — `rpId` ties the passkey to the domain

```
Attacker replays old signature
  │── POST /passkey/login/verify ─────>│
  │   { signature from 5 min ago }     │── Challenge not found
  │<── 400 "Challenge expired"         │   (already consumed)
```

## API Summary

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/auth/login` | - | Email + password → token |
| POST | `/auth/logout` | Bearer | Invalidate session |
| POST | `/passkey/login/options` | - | Get challenge + allowCredentials |
| POST | `/passkey/login/verify` | - | Verify signature → token |
| POST | `/passkey/register/options` | Bearer | Get registration challenge |
| POST | `/passkey/register/verify` | Bearer | Complete registration |
| GET | `/passkey/list` | Bearer | List passkeys |
| POST | `/passkey/remove` | Bearer | Remove passkey (password required) |
| GET | `/passkey/should-prompt` | Bearer | Check prompt status |
| POST | `/passkey/dismiss-prompt` | Bearer | Dismiss prompt |
| GET | `/me/profile` | Bearer | User profile |
| GET | `/me/activity` | Bearer | Login activity log |
