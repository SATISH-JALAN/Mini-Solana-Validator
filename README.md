# Mini Solana Validator

[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178c6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-18%2B-43853d?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![JSON-RPC](https://img.shields.io/badge/Protocol-JSON--RPC%202.0-0f766e)](https://www.jsonrpc.org/specification)

**A compact, in-memory Solana-compatible JSON-RPC server for local testing and challenge workflows.**

## One-Line Overview

- **Purpose:** Simulate core Solana behavior without running a full validator.
- **Shape:** Single-node, in-memory runtime with deterministic state.
- **Interface:** JSON-RPC 2.0 over HTTP on `http://localhost:3000`.
- **Scope:** SOL transfers, SPL tokens, ATA creation, and signed transaction execution.

## At a Glance

| Area | One-liner |
|---|---|
| Ledger | `Map`-based in-memory accounts, signatures, and blockhashes |
| Safety | Atomic tx execution with snapshot + rollback |
| Crypto | Ed25519 signature verification via `tweetnacl` |
| Compatibility | Solana-style account layouts for mints and token accounts |
| Runtime | Node.js + TypeScript + Express |

## Why This Project

This project gives you the fastest path from "I have Solana transactions" to "I can validate behavior locally".

- No heavyweight node startup.
- No chain sync.
- No persistence overhead.
- Just predictable execution for tests and demos.

## Features

- **System Program:** create accounts, assign owners, transfer lamports, allocate space.
- **SPL Token Program:** initialize mint/account, mint, transfer, burn, close account.
- **ATA Program:** derive and create associated token accounts, including idempotent create.
- **RPC Surface:** practical subset of high-value Solana RPC methods.
- **Challenge-Ready Layout:** all runtime logic in one file, easy to submit and review.

## Tech Stack

- `Node.js`
- `TypeScript`
- `Express`
- `@solana/web3.js`
- `tweetnacl`
- `bs58`

## Project Structure

```text
.
|-- package.json
`-- src/
    `-- index.ts
```

Everything is intentionally centralized in `src/index.ts`:
- ledger/state
- program execution
- transaction processor
- JSON-RPC server

## Quick Start

### 1. Install

```bash
npm install
```

### 2. Run

```bash
npm start
```

### 3. Endpoint

```text
http://localhost:3000
```

## RPC Methods

### Cluster and Status
- `getVersion`
- `getSlot`
- `getBlockHeight`
- `getHealth`
- `getEpochInfo`

### Blockhash and Fees
- `getLatestBlockhash`
- `getRecentBlockhash`
- `isBlockhashValid`
- `getFeeForMessage`

### Accounts
- `getBalance`
- `getAccountInfo`
- `getMultipleAccounts`
- `getMinimumBalanceForRentExemption`

### Tokens
- `getTokenAccountBalance`
- `getTokenSupply`
- `getTokenAccountsByOwner`

### Transactions
- `requestAirdrop`
- `sendTransaction`
- `getSignatureStatuses`
- `simulateTransaction` (stub)
- `confirmTransaction` (stub)

## Program Support

### System Program
- Create Account
- Assign
- Transfer
- Create Account With Seed
- Allocate

### SPL Token Program
- Initialize Mint / Initialize Mint2
- Initialize Account / Initialize Account3
- Mint To
- Transfer / TransferChecked
- Burn
- Close Account

### Associated Token Account Program
- Create ATA
- Create ATA Idempotent
- PDA derivation verification

## Example Requests

### Health check (PowerShell)

```powershell
Invoke-RestMethod -Uri http://localhost:3000 -Method POST -ContentType "application/json" -Body '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
```

### Health check (curl)

```bash
curl -X POST http://localhost:3000 \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
```

### Request airdrop

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "requestAirdrop",
  "params": ["<BASE58_PUBKEY>", 1000000000]
}
```

### Get token supply

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "getTokenSupply",
  "params": ["<MINT_PUBKEY>"]
}
```

## Behavioral Notes

- State is in-memory and resets on process restart.
- Failed instruction execution restores all touched accounts.
- Blockhashes and signatures are tracked in-memory per runtime.
- Unknown programs are ignored unless they affect supported flows.
- Request body limit is `1mb`.

## Known Limits

- Not a full validator or consensus node.
- No persistent database.
- Focused RPC coverage for challenge requirements.
- `simulateTransaction` and `confirmTransaction` are lightweight stubs.

## License

ISC
