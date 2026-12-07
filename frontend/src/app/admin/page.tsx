"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileSpreadsheet,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import {
  api,
  type AdminCredentialRowDTO,
  type ProposalDTO,
  type UserDTO,
} from "@/lib/api";

const ADMIN_SIGNERS = [
  { email: "registrar@sknsits.edu.in", label: "Registrar (Dr. Rajesh Deshmukh)" },
  { email: "dean@sknsits.edu.in", label: "Dean Academics (Dr. Sunita Patil)" },
  { email: "coe@sknsits.edu.in", label: "Controller of Exams (Prof. Amit Kulkarni)" },
  { email: "principal@sknsits.edu.in", label: "Principal (Dr. M. S. Rohokale)" },
  { email: "compliance@sknsits.edu.in", label: "Compliance Officer (Adv. Priya Joshi)" },
];

const SAMPLE_JSON_STUDENTS = JSON.stringify(
  [
    {
      email: "meera.joshi@sknsits.edu.in",
      prn: "72219088M",
      full_name: "Meera Joshi",
      degree: "B.E. Computer Engineering",
      honors: "First Class with Distinction",
      cgpa: "9.54",
      graduation_year: 2026,
    },
  ],
  null,
  2
);

export default function AdminPage() {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserDTO | null>(null);
  const [proposals, setProposals] = useState<ProposalDTO[]>([]);
  const [credentials, setCredentials] = useState<AdminCredentialRowDTO[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Batch staging state
  const [cohortYear, setCohortYear] = useState(2026);
  const [programName, setProgramName] = useState("B.E. Computer Engineering");
  const [studentsJson, setStudentsJson] = useState(SAMPLE_JSON_STUDENTS);
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [stagedPreview, setStagedPreview] = useState<
    Array<{ credential_hash_id: string; merkle_root: string; prn: string }>
  >([]);

  // Revocation modal state
  const [revokeTarget, setRevokeTarget] = useState<AdminCredentialRowDTO | null>(null);
  const [revokeReason, setRevokeReason] = useState("Academic integrity / GDPR erasure request");
  const [erasePii, setErasePii] = useState(true);

  const refreshData = useCallback(async (authToken: string) => {
    setLoading(true);
    try {
      const [props, creds] = await Promise.all([
        api.getProposals(authToken),
        api.getAdminCredentials(authToken),
      ]);
      setProposals(props);
      setCredentials(creds);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load admin data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const saved = localStorage.getItem("acv_admin_token");
    const savedUser = localStorage.getItem("acv_admin_user");
    if (saved && savedUser) {
      setToken(saved);
      setUser(JSON.parse(savedUser));
      refreshData(saved);
    }
  }, [refreshData]);

  async function handleSignerLogin(email: string) {
    setError(null);
    setLoading(true);
    try {
      const res = await api.login({ email, dev_role: "ADMIN_SIGNER" });
      localStorage.setItem("acv_admin_token", res.access_token);
      localStorage.setItem("acv_admin_user", JSON.stringify(res.user));
      setToken(res.access_token);
      setUser(res.user);
      await refreshData(res.access_token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Login failed");
      setLoading(false);
    }
  }

  function handleLogout() {
    localStorage.removeItem("acv_admin_token");
    localStorage.removeItem("acv_admin_user");
    setToken(null);
    setUser(null);
    setProposals([]);
    setCredentials([]);
  }

  async function handleStageJson(e: React.FormEvent) {
    e.preventDefault();
    if (!token) return;
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const parsed = JSON.parse(studentsJson);
      const res = await api.stageCredentials(token, {
        cohort_year: cohortYear,
        program_name: programName,
        students: parsed,
      });
      setStagedPreview(res.staged_credentials);
      setNotice(
        `Staged ${res.staged_credentials.length} credential(s). Proposal ${res.proposal.id.slice(
          0,
          8
        )} queued for 3-of-5 Safe approval.`
      );
      await refreshData(token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to stage batch");
    } finally {
      setLoading(false);
    }
  }

  async function handleStageCsv() {
    if (!token || !csvFile) return;
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const res = await api.stageCsv(token, csvFile, cohortYear, programName);
      setStagedPreview(res.staged_credentials);
      setNotice(`CSV staged: ${res.staged_credentials.length} salted Merkle trees created.`);
      setCsvFile(null);
      await refreshData(token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to upload CSV");
    } finally {
      setLoading(false);
    }
  }

  async function handleSignProposal(proposalId: string, signerEmail: string) {
    if (!token) return;
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const updated = await api.signProposal(token, proposalId, signerEmail);
      setNotice(
        updated.status === "EXECUTED"
          ? `3-of-5 quorum reached! Executed on-chain (${updated.executed_tx_hash?.slice(0, 14)}...).`
          : `Signature recorded (${updated.signatures_count}/${updated.required_threshold}).`
      );
      await refreshData(token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to sign proposal");
    } finally {
      setLoading(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!token || !revokeTarget) return;
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const prop = await api.revokeCredential(token, revokeTarget.id, revokeReason, erasePii);
      setNotice(
        `Revocation proposal ${prop.id.slice(0, 8)} created (0/3 signatures). Approve in the 3-of-5 queue below.`
      );
      setRevokeTarget(null);
      await refreshData(token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to stage revocation");
    } finally {
      setLoading(false);
    }
  }

  if (!token || !user) {
    return (
      <div className="mx-auto max-w-2xl rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
            <Users className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-900">
              3-of-5 Safe Multi-Sig Admin Portal
            </h1>
            <p className="text-sm text-slate-500">
              Select an authorized SKN SITS Governance Signer to authenticate.
            </p>
          </div>
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
            {error}
          </div>
        )}

        <div className="mt-6 space-y-2.5">
          {ADMIN_SIGNERS.map((s) => (
            <button
              key={s.email}
              onClick={() => handleSignerLogin(s.email)}
              disabled={loading}
              className="flex w-full items-center justify-between rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-left transition hover:border-indigo-300 hover:bg-indigo-50/50"
            >
              <div>
                <div className="text-sm font-semibold text-slate-900">{s.label}</div>
                <div className="text-xs text-slate-500">{s.email}</div>
              </div>
              <span className="rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white">
                Sign In
              </span>
            </button>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold text-slate-900">
              Institutional Governance &amp; Batch Issuance
            </h1>
            <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-xs font-semibold text-indigo-700">
              {user.signer_title || "Admin Signer"}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Signed in as {user.display_name} ({user.email}) · Signer EOA:{" "}
            <code className="font-mono text-slate-700">{user.signer_eoa_addr}</code>
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => refreshData(token)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <button
            onClick={handleLogout}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Switch Signer
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {notice}
        </div>
      )}

      {/* Batch Staging + Live Merkle Preview */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-7">
          <div className="flex items-center gap-2">
            <Plus className="h-4 w-4 text-indigo-600" />
            <h2 className="text-base font-semibold text-slate-900">
              Stage Cohort Credentials (Salted Merkle Trees)
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Generates AES-256-GCM encrypted off-chain claims + unique 32-byte salts and queues a
            3-of-5 Safe transaction.
          </p>

          <form onSubmit={handleStageJson} className="mt-4 space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-medium text-slate-700">Cohort Year</label>
                <input
                  type="number"
                  value={cohortYear}
                  onChange={(e) => setCohortYear(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700">Program Name</label>
                <input
                  type="text"
                  value={programName}
                  onChange={(e) => setProgramName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">
                Students JSON Batch
              </label>
              <textarea
                rows={7}
                value={studentsJson}
                onChange={(e) => setStudentsJson(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-800"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <button
                type="submit"
                disabled={loading}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                Build Salted Merkle Trees &amp; Propose
              </button>

              <div className="flex items-center gap-2">
                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50">
                  <FileSpreadsheet className="h-3.5 w-3.5" />
                  {csvFile ? csvFile.name : "Upload CSV"}
                  <input
                    type="file"
                    accept=".csv"
                    className="hidden"
                    onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
                  />
                </label>
                {csvFile && (
                  <button
                    type="button"
                    onClick={handleStageCsv}
                    className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
                  >
                    Stage CSV
                  </button>
                )}
              </div>
            </div>
          </form>
        </div>

        {/* Merkle Preview Panel */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-5">
          <h2 className="text-base font-semibold text-slate-900">
            Generated Zero-PII Anchors Preview
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Only these 32-byte hashes ever touch Polygon Amoy. Student PII never leaves PostgreSQL.
          </p>
          {stagedPreview.length === 0 ? (
            <div className="mt-6 rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
              Stage a student batch to inspect generated per-student salted Merkle roots.
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              {stagedPreview.map((item) => (
                <div
                  key={item.credential_hash_id}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs"
                >
                  <div className="font-semibold text-slate-800">PRN: {item.prn}</div>
                  <div className="mt-1 truncate font-mono text-[11px] text-slate-600">
                    ID: {item.credential_hash_id}
                  </div>
                  <div className="truncate font-mono text-[11px] text-indigo-700">
                    Root: {item.merkle_root}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 3-of-5 Multi-Sig Governance Queue */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              3-of-5 Multi-Sig Governance Queue
            </h2>
            <p className="text-xs text-slate-500">
              Requires 3 distinct EIP-191 approvals across institutional signers before on-chain
              execution.
            </p>
          </div>
          <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-medium text-slate-700">
            {proposals.filter((p) => p.status === "PENDING").length} Pending
          </span>
        </div>

        <div className="mt-4 space-y-4">
          {proposals.length === 0 && (
            <div className="rounded-lg border border-dashed border-slate-200 p-6 text-center text-sm text-slate-500">
              No governance proposals yet.
            </div>
          )}
          {proposals.map((prop) => {
            const approvedEmails = new Set(prop.approvals_json.map((a) => a.signer_email));
            return (
              <div
                key={prop.id}
                className="rounded-xl border border-slate-200 bg-slate-50/70 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`rounded-md px-2 py-0.5 text-xs font-semibold ${
                        prop.action_type === "REVOKE"
                          ? "bg-red-100 text-red-700"
                          : "bg-indigo-100 text-indigo-700"
                      }`}
                    >
                      {prop.action_type}
                    </span>
                    <span className="font-mono text-xs text-slate-600">
                      SafeTx: {prop.safe_tx_hash.slice(0, 14)}...{prop.safe_tx_hash.slice(-6)}
                    </span>
                    <span className="text-xs text-slate-500">
                      ({prop.target_cred_ids.length} credential
                      {prop.target_cred_ids.length === 1 ? "" : "s"})
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                        prop.status === "EXECUTED"
                          ? "bg-emerald-100 text-emerald-700"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {prop.status === "EXECUTED" ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <KeyRound className="h-3.5 w-3.5" />
                      )}
                      {prop.signatures_count}/{prop.required_threshold} · {prop.status}
                    </span>
                  </div>
                </div>

                {/* Signer Pills */}
                <div className="mt-3 flex flex-wrap gap-2">
                  {ADMIN_SIGNERS.map((signer) => {
                    const signed = approvedEmails.has(signer.email);
                    return (
                      <button
                        key={signer.email}
                        disabled={signed || prop.status !== "PENDING" || loading}
                        onClick={() => handleSignProposal(prop.id, signer.email)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                          signed
                            ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                            : prop.status === "PENDING"
                            ? "border-slate-300 bg-white text-slate-700 hover:border-indigo-400 hover:bg-indigo-50"
                            : "border-slate-200 bg-slate-100 text-slate-400"
                        }`}
                      >
                        {signed ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                        ) : (
                          <KeyRound className="h-3.5 w-3.5 text-slate-400" />
                        )}
                        {signer.label.split(" (")[0]}
                      </button>
                    );
                  })}
                </div>

                {prop.executed_tx_hash && (
                  <div className="mt-2 font-mono text-[11px] text-emerald-700">
                    Executed Tx: {prop.executed_tx_hash}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Credentials Registry Table */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h2 className="text-base font-semibold text-slate-900">Issued Credentials Registry</h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2 pr-4 font-semibold">Student</th>
                <th className="py-2 pr-4 font-semibold">PRN</th>
                <th className="py-2 pr-4 font-semibold">Program</th>
                <th className="py-2 pr-4 font-semibold">Merkle Root</th>
                <th className="py-2 pr-4 font-semibold">Status</th>
                <th className="py-2 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {credentials.map((c) => (
                <tr key={c.id}>
                  <td className="py-3 pr-4">
                    <div className="font-medium text-slate-900">{c.student_name || c.student_email}</div>
                    <div className="text-[11px] text-slate-500">{c.student_email}</div>
                  </td>
                  <td className="py-3 pr-4 font-mono text-slate-700">{c.prn}</td>
                  <td className="py-3 pr-4 text-slate-700">
                    {c.program_name} ({c.cohort_year})
                  </td>
                  <td className="py-3 pr-4 font-mono text-[11px] text-slate-600">
                    {c.merkle_root.slice(0, 12)}...{c.merkle_root.slice(-6)}
                  </td>
                  <td className="py-3 pr-4">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                        c.status === "ACTIVE"
                          ? "bg-emerald-100 text-emerald-700"
                          : c.status === "REVOKED"
                          ? "bg-red-100 text-red-700"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {c.status === "ACTIVE" ? (
                        <ShieldCheck className="h-3 w-3" />
                      ) : (
                        <ShieldAlert className="h-3 w-3" />
                      )}
                      {c.status}
                    </span>
                  </td>
                  <td className="py-3 text-right">
                    {c.status === "ACTIVE" && (
                      <button
                        onClick={() => setRevokeTarget(c)}
                        className="rounded-md border border-red-200 bg-red-50 px-2.5 py-1 text-[11px] font-semibold text-red-700 hover:bg-red-100"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Revocation Modal */}
      {revokeTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl">
            <div className="flex items-center gap-2 text-red-600">
              <AlertTriangle className="h-5 w-5" />
              <h3 className="text-base font-bold">Stage 3-of-5 Credential Revocation</h3>
            </div>
            <p className="mt-2 text-xs text-slate-600">
              Revoking credential for <strong>{revokeTarget.student_name}</strong> (PRN{" "}
              {revokeTarget.prn}). Requires 3-of-5 Safe signatures to execute on-chain.
            </p>
            <div className="mt-4 space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700">Reason</label>
                <input
                  type="text"
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <label className="flex items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={erasePii}
                  onChange={(e) => setErasePii(e.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  <strong>GDPR Article 17 Erasure:</strong> Permanently hard-delete off-chain
                  encrypted claims and salts upon on-chain revocation.
                </span>
              </label>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                onClick={() => setRevokeTarget(null)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmRevoke}
                className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700"
              >
                Stage Revocation Proposal
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

