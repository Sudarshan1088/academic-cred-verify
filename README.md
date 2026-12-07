# Academic Credential Verification System

Enterprise-grade, privacy-preserving academic credential issuance, selective disclosure, and AI forensics verification platform built for **SKN Sinhgad Institute of Technology and Science** (targeting **Polygon Amoy Testnet**, Chain ID `80002`, with full `LOCAL_DEV` Anvil support).

## Architecture Overview

1. **Zero PII On-Chain (`contracts/CredentialRegistry.sol`)**
   - Only 32-byte opaque `credentialId` hashes and per-student salted Merkle roots touch Polygon.
   - Double-hashed OpenZeppelin `StandardMerkleTree`-compatible leaves (`keccak256(bytes.concat(keccak256(abi.encode(claimKey, claimValue, salt))))`) with lexicographically sorted sibling proofs.
   - All state-mutating operations (`batchIssueCredentials`, `revokeCredential`, `updateCredentialRoot`) are strictly gated to a **3-of-5 Safe Multi-Sig** (`SAFE_MULTISIG`).
2. **AES-256-GCM Off-Chain Storage & GDPR Art. 17 Compliance (`backend/`)**
   - Claim values and 32-byte salts are encrypted at rest in PostgreSQL using AES-256-GCM.
   - Revocation with erasure hard-deletes off-chain claim rows + salts, rendering historical on-chain hashes unrecoverable.
   - Selective disclosure exports follow **W3C Verifiable Credentials Data Model v2.0 (JSON-LD)**.
3. **Gasless Student UX (ERC-4337)**
   - Students sign in with email/OAuth and receive a deterministic counterfactual Smart Contract Account (SCA) protected by Paymaster allowlisting and Redis rate limits.
4. **Stateless 3-Stage Hybrid AI Forensics (`backend/app/forensics/`)**
   - **Stage 1:** `pikepdf` + `pypdf` metadata, `%%EOF` incremental edit count, annotation, and font subset checks.
   - **Stage 2:** In-memory Error Level Analysis (ELA) at JPEG Q90 + OpenCV contour bounding-box anomaly extraction and heatmap overlay.
   - **Stage 3:** ONNX Runtime CNN classifier (`backend/models/ela_tamper.onnx`) with deterministic OpenCV ELA statistical z-score fallback.
   - Uploaded PDFs are processed strictly in RAM and discarded immediately after inference.

---

## Quickstart (Local Development)

### 1. Environment Setup
```bash
cp .env.example .env
```

### 2. Smart Contracts (Foundry)
```bash
cd contracts
forge test -vvv --gas-report
```

To run a local Anvil chain and deploy `MockSafeMultiSig` + `CredentialRegistry`:
```bash
anvil --chain-id 31337
# In a second terminal:
cd contracts
forge script script/DeployAmoy.s.sol:DeployAmoy --rpc-url http://127.0.0.1:8545 --broadcast
```
Copy the printed `MockSafeMultiSig` and `CredentialRegistry` addresses into `.env` (`SAFE_MULTISIG_ADDRESS`, `CREDENTIAL_REGISTRY_ADDRESS`, `NEXT_PUBLIC_SAFE_ADDRESS`, `NEXT_PUBLIC_REGISTRY_ADDRESS`).

### 3. Infrastructure (PostgreSQL 16 + Redis 7)
```bash
docker compose up -d postgres redis
```
Or for quick standalone local testing without Docker, point `DATABASE_URL` in `.env` to `sqlite+aiosqlite:///./dev_acv.db`.

### 4. Backend & Database Migrations
```bash
cd backend
pip install -r requirements.txt
alembic upgrade head   # when using PostgreSQL
cd ..
python scripts/seed_demo.py
cd backend
uvicorn app.main:app --reload --port 8000
```

### 5. Frontend (Next.js App Router)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`:
- `/admin` — 3-of-5 Safe Multi-Sig Governance Queue & Cohort CSV/JSON Issuance
- `/student` — Gasless Student Wallet, Selective Disclosure Picker, QR & W3C VC 2.0 Export
- `/verify` — Dual-Mode Employer Verifier (Cryptographic Merkle Proof + Legacy PDF AI Forensics)

---

## Running Verification Tests

```bash
# 1. Solidity unit, fuzz & gas benchmark tests
cd contracts && forge test -vvv --gas-report

# 2. Python <-> Solidity on-chain Merkle parity + Forensics + End-to-End API tests
cd ../backend && pytest -v tests/
```

---

## Deploying to Polygon Amoy (Chain ID `80002`)

1. Set `LOCAL_DEV=false`, `CHAIN_ID=80002`, `RPC_URL=<your Amoy RPC>`, `SAFE_MULTISIG_ADDRESS=<your 3-of-5 Safe>`, and `PRIVATE_KEY=<deployer key>` in `.env`.
2. Deploy `CredentialRegistry`:
   ```bash
   cd contracts
   forge script script/DeployAmoy.s.sol:DeployAmoy --rpc-url $AMOY_RPC_URL --broadcast --verify
   ```
3. Export ABI for backend:
   ```bash
   jq .abi out/CredentialRegistry.sol/CredentialRegistry.json > ../backend/app/core/CredentialRegistry.abi.json
   ```

## Training & Exporting the ONNX ELA Classifier

```bash
python ml-training/train_ela_cnn.py --data-dir /path/to/casia_ela_dataset --epochs 10
python ml-training/export_onnx.py --checkpoint ml-training/checkpoints/ela_efficientnet_b0.pt
```

