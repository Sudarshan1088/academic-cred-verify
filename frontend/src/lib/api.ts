export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export interface UserDTO {
  id: string;
  institution_id: string;
  email: string;
  role: "STUDENT" | "ADMIN_SIGNER" | "VERIFIER";
  smart_account_addr?: string | null;
  signer_eoa_addr?: string | null;
  prn_number?: string | null;
  display_name?: string | null;
  signer_title?: string | null;
}

export interface AuthResponseDTO {
  access_token: string;
  token_type: string;
  user: UserDTO;
}

export interface ClaimPreviewDTO {
  claim_key: string;
  claim_value: string;
  leaf_hash: string;
  leaf_index: number;
}

export interface StudentCredentialDTO {
  id: string;
  credential_hash_id: string;
  cohort_year: number;
  program_name: string;
  merkle_root: string;
  version: number;
  status: string;
  anchor_tx_hash?: string | null;
  issued_at?: string | null;
  claims: ClaimPreviewDTO[];
}

export interface ProposalDTO {
  id: string;
  safe_tx_hash: string;
  action_type: string;
  target_cred_ids: string[];
  signatures_count: number;
  required_threshold: number;
  status: string;
  approvals_json: Array<{
    signer_id: string;
    signer_email: string;
    signer_title: string;
    signer_address: string;
    signature: string;
    signed_at: string;
  }>;
  executed_tx_hash?: string | null;
  created_at: string;
  executed_at?: string | null;
}

export interface AdminCredentialRowDTO {
  id: string;
  credential_hash_id: string;
  student_email: string;
  student_name: string | null;
  prn: string | null;
  program_name: string;
  cohort_year: number;
  merkle_root: string;
  version: number;
  status: string;
  anchor_tx_hash?: string | null;
  revocation_tx_hash?: string | null;
  issued_at?: string | null;
  revoked_at?: string | null;
}

export interface CreateDisclosureResponseDTO {
  session_id: string;
  share_token: string;
  verify_url: string;
  expires_at: string;
  disclosed_keys: string[];
  vc_payload: Record<string, unknown>;
}

export interface VerifyProofResponseDTO {
  verified: boolean;
  credential_hash_id: string;
  merkle_root: string;
  issuer_did: string;
  issuer_name: string;
  status_onchain: string;
  block_number: number;
  anchor_tx_hash?: string | null;
  registry_contract: string;
  chain_id: number;
  latency_ms: number;
  claims: Array<{
    claim_key: string;
    claim_value: string;
    leaf_hash: string;
    verified: boolean;
  }>;
}

export interface ForensicsResponseDTO {
  doc_sha256_hash: string;
  tamper_probability: number;
  verdict: "LOW_RISK" | "MANUAL_REVIEW" | "HIGH_TAMPER_PROBABILITY";
  is_authentic: boolean;
  structural_risk: number;
  visual_ela_risk: number;
  inference_mode: string;
  metadata_flags: string[];
  pdf_metadata: Record<string, string>;
  eof_markers: number;
  bounding_boxes: Array<{
    x: number;
    y: number;
    w: number;
    h: number;
    area: number;
    mean_residual: number;
  }>;
  original_preview_b64?: string | null;
  heatmap_b64?: string | null;
  latency_ms: number;
}

async function request<T>(path: string, opts: RequestInit = {}, token?: string | null): Promise<T> {
  const headers: Record<string, string> = {
    ...(opts.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (!(opts.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${API_BASE}${path}`, { ...opts, headers });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errBody.detail || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (payload: { email: string; dev_role?: string; display_name?: string; prn_number?: string }) =>
    request<AuthResponseDTO>("/api/v1/auth/oauth", { method: "POST", body: JSON.stringify(payload) }),

  getDevPersonas: () =>
    request<{
      dev_auth_bypass: boolean;
      admin_signers: Array<{ email: string; display_name: string; signer_title: string; signer_eoa_addr: string }>;
      users: Array<{ email: string; role: string; display_name: string | null; signer_title: string | null }>;
    }>("/api/v1/auth/dev-personas"),

  stageCredentials: (
    token: string,
    payload: {
      cohort_year: number;
      program_name: string;
      students: Array<{
        email: string;
        prn: string;
        full_name: string;
        degree: string;
        honors: string;
        cgpa: string;
        graduation_year: number;
      }>;
    }
  ) =>
    request<{ proposal: ProposalDTO; staged_credentials: Array<{ credential_hash_id: string; merkle_root: string; prn: string }> }>(
      "/api/v1/admin/credentials/stage",
      { method: "POST", body: JSON.stringify(payload) },
      token
    ),

  stageCsv: (token: string, file: File, cohortYear: number, programName: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("cohort_year", String(cohortYear));
    fd.append("program_name", programName);
    return request<{ proposal: ProposalDTO; staged_credentials: Array<{ credential_hash_id: string; merkle_root: string; prn: string }> }>(
      "/api/v1/admin/credentials/stage-csv",
      { method: "POST", body: fd },
      token
    );
  },

  getProposals: (token: string) => request<ProposalDTO[]>("/api/v1/admin/proposals", {}, token),
  getAdminCredentials: (token: string) => request<AdminCredentialRowDTO[]>("/api/v1/admin/credentials", {}, token),

  signProposal: (token: string, proposalId: string, signerEmail?: string) =>
    request<ProposalDTO>(
      `/api/v1/admin/proposals/${proposalId}/sign`,
      { method: "POST", body: JSON.stringify({ signer_email: signerEmail }) },
      token
    ),

  revokeCredential: (token: string, credId: string, reason: string, eraseOffchainPii = true) =>
    request<ProposalDTO>(
      `/api/v1/admin/credentials/${credId}/revoke`,
      { method: "POST", body: JSON.stringify({ reason, erase_offchain_pii: eraseOffchainPii }) },
      token
    ),

  getStudentCredentials: (token: string) => request<StudentCredentialDTO[]>("/api/v1/student/credentials", {}, token),

  createDisclosure: (token: string, credentialId: string, disclosedKeys: string[], ttlHours = 72) =>
    request<CreateDisclosureResponseDTO>(
      "/api/v1/student/disclosures",
      {
        method: "POST",
        body: JSON.stringify({ credential_id: credentialId, disclosed_keys: disclosedKeys, ttl_hours: ttlHours }),
      },
      token
    ),

  verifyByToken: (shareToken: string) => request<VerifyProofResponseDTO>(`/api/v1/verify/session/${encodeURIComponent(shareToken)}`),

  verifyByProofJson: (vcPayload: Record<string, unknown>) =>
    request<VerifyProofResponseDTO>("/api/v1/verify/proof", {
      method: "POST",
      body: JSON.stringify({ vc_payload: vcPayload }),
    }),

  verifyLegacyPdf: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return request<ForensicsResponseDTO>("/api/v1/verify/legacy-pdf", { method: "POST", body: fd });
  },
};

