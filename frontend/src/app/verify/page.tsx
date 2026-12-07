"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileSearch,
  ShieldAlert,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import {
  api,
  type ForensicsResponseDTO,
  type VerifyProofResponseDTO,
} from "@/lib/api";

function VerifyContent() {
  const searchParams = useSearchParams();
  const initialTab = searchParams.get("tab") === "forensics" ? "forensics" : "merkle";
  const initialToken = searchParams.get("token") || "";

  const [activeTab, setActiveTab] = useState<"merkle" | "forensics">(initialTab);
  const [tokenOrLink, setTokenOrLink] = useState(initialToken);
  const [vcJsonInput, setVcJsonInput] = useState("");
  const [merkleResult, setMerkleResult] = useState<VerifyProofResponseDTO | null>(null);

  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [forensicsResult, setForensicsResult] = useState<ForensicsResponseDTO | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runTokenVerification = useCallback(async (rawInput: string) => {
    const trimmed = rawInput.trim();
    if (!trimmed) return;
    const token = trimmed.includes("token=")
      ? trimmed.split("token=").pop()?.split("&")[0] || trimmed
      : trimmed;

    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyByToken(token);
      setMerkleResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Verification failed");
      setMerkleResult(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialToken) {
      runTokenVerification(initialToken);
    }
  }, [initialToken, runTokenVerification]);

  async function handleJsonVerify(e: React.FormEvent) {
    e.preventDefault();
    if (!vcJsonInput.trim()) return;
    setError(null);
    setLoading(true);
    try {
      const parsed = JSON.parse(vcJsonInput);
      const res = await api.verifyByProofJson(parsed);
      setMerkleResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid W3C VC 2.0 JSON");
      setMerkleResult(null);
    } finally {
      setLoading(false);
    }
  }

  async function handlePdfInspect(fileToInspect: File) {
    setPdfFile(fileToInspect);
    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyLegacyPdf(fileToInspect);
      setForensicsResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "PDF forensics inspection failed");
      setForensicsResult(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Employer &amp; Verifier Portal</h1>
          <p className="text-sm text-slate-500">
            Verify on-chain salted Merkle proofs or audit legacy PDF transcripts via stateless AI
            forensics.
          </p>
        </div>

        <div className="inline-flex rounded-xl border border-slate-200 bg-white p-1 shadow-sm">
          <button
            onClick={() => setActiveTab("merkle")}
            className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition ${
              activeTab === "merkle"
                ? "bg-indigo-600 text-white"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <ShieldCheck className="h-4 w-4" />
            Cryptographic Proof Verifier
          </button>
          <button
            onClick={() => setActiveTab("forensics")}
            className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition ${
              activeTab === "forensics"
                ? "bg-indigo-600 text-white"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <FileSearch className="h-4 w-4" />
            Legacy PDF AI Forensics
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}

      {activeTab === "merkle" ? (
        <div className="space-y-6">
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Share Link / Token */}
            <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
              <h2 className="text-base font-semibold text-slate-900">
                Verify via Share Link or Token
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Paste the student&apos;s share URL or disclosure token from their QR code.
              </p>
              <div className="mt-4 flex gap-2">
                <input
                  type="text"
                  value={tokenOrLink}
                  onChange={(e) => setTokenOrLink(e.target.value)}
                  placeholder="https://.../verify?token=..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
                <button
                  onClick={() => runTokenVerification(tokenOrLink)}
                  disabled={loading || !tokenOrLink.trim()}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  Verify
                </button>
              </div>
            </div>

            {/* W3C VC 2.0 JSON */}
            <form
              onSubmit={handleJsonVerify}
              className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
            >
              <h2 className="text-base font-semibold text-slate-900">
                Verify Raw W3C VC 2.0 JSON Proof
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Paste the exported JSON-LD payload directly for independent offline/on-chain check.
              </p>
              <textarea
                rows={4}
                value={vcJsonInput}
                onChange={(e) => setVcJsonInput(e.target.value)}
                placeholder='{ "@context": ["https://www.w3.org/ns/credentials/v2", ...], "proof": ... }'
                className="mt-3 w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs"
              />
              <button
                type="submit"
                disabled={loading || !vcJsonInput.trim()}
                className="mt-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                Verify JSON Payload
              </button>
            </form>
          </div>

          {merkleResult && (
            <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
              <div
                className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border p-4 ${
                  merkleResult.verified
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-red-200 bg-red-50 text-red-900"
                }`}
              >
                <div className="flex items-center gap-3">
                  {merkleResult.verified ? (
                    <CheckCircle2 className="h-7 w-7 text-emerald-600" />
                  ) : (
                    <XCircle className="h-7 w-7 text-red-600" />
                  )}
                  <div>
                    <div className="text-base font-bold">
                      {merkleResult.verified
                        ? "Cryptographically Verified Authentic"
                        : `Verification Failed (${merkleResult.status_onchain})`}
                    </div>
                    <div className="text-xs opacity-80">
                      Issuer: {merkleResult.issuer_name} ({merkleResult.issuer_did})
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-3 text-xs font-medium">
                  <span className="inline-flex items-center gap-1 rounded-full bg-white/80 px-3 py-1 text-slate-800">
                    <Clock className="h-3.5 w-3.5" />
                    {merkleResult.latency_ms} ms
                  </span>
                  <span className="rounded-full bg-white/80 px-3 py-1 text-slate-800">
                    Chain {merkleResult.chain_id} · Block #{merkleResult.block_number}
                  </span>
                </div>
              </div>

              <div className="mt-5 grid gap-3 text-xs text-slate-600 sm:grid-cols-2">
                <div className="rounded-lg bg-slate-50 p-3">
                  <span className="font-semibold text-slate-700">Credential ID:</span>{" "}
                  <code className="break-all font-mono">{merkleResult.credential_hash_id}</code>
                </div>
                <div className="rounded-lg bg-slate-50 p-3">
                  <span className="font-semibold text-slate-700">Registry Contract:</span>{" "}
                  <code className="break-all font-mono">{merkleResult.registry_contract}</code>
                </div>
              </div>

              <div className="mt-5">
                <h3 className="text-sm font-semibold text-slate-900">
                  Disclosed &amp; Verified Claims
                </h3>
                <div className="mt-2 divide-y divide-slate-100 rounded-xl border border-slate-200">
                  {merkleResult.claims.map((c) => (
                    <div
                      key={c.claim_key}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm"
                    >
                      <div>
                        <span className="text-xs font-semibold uppercase text-slate-500">
                          {c.claim_key.replace(/_/g, " ")}:
                        </span>{" "}
                        <span className="font-semibold text-slate-900">{c.claim_value}</span>
                      </div>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                          c.verified
                            ? "bg-emerald-100 text-emerald-700"
                            : "bg-red-100 text-red-700"
                        }`}
                      >
                        {c.verified ? "Merkle Proof Valid" : "Proof Invalid"}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-6">
          {/* PDF Upload */}
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-300 bg-white p-10 text-center transition hover:border-indigo-400 hover:bg-indigo-50/30">
            <Upload className="h-8 w-8 text-indigo-600" />
            <div className="mt-3 text-sm font-semibold text-slate-900">
              {loading
                ? "Running 3-Stage In-Memory AI Forensics..."
                : pdfFile
                ? `Inspected: ${pdfFile.name} (Click to inspect another PDF)`
                : "Drop a legacy PDF transcript here or click to upload"}
            </div>
            <p className="mt-1 text-xs text-slate-500">
              Stateless RAM processing (max 10 MB). PDF bytes are discarded immediately after
              inference.
            </p>
            <input
              type="file"
              accept="application/pdf,.pdf"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handlePdfInspect(f);
              }}
            />
          </label>

          {forensicsResult && (
            <div className="space-y-6 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
              {/* Verdict Gauge Banner */}
              <div
                className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border p-4 ${
                  forensicsResult.verdict === "LOW_RISK"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : forensicsResult.verdict === "MANUAL_REVIEW"
                    ? "border-amber-200 bg-amber-50 text-amber-900"
                    : "border-red-200 bg-red-50 text-red-900"
                }`}
              >
                <div className="flex items-center gap-3">
                  {forensicsResult.verdict === "LOW_RISK" ? (
                    <ShieldCheck className="h-7 w-7 text-emerald-600" />
                  ) : forensicsResult.verdict === "MANUAL_REVIEW" ? (
                    <AlertTriangle className="h-7 w-7 text-amber-600" />
                  ) : (
                    <ShieldAlert className="h-7 w-7 text-red-600" />
                  )}
                  <div>
                    <div className="text-base font-bold">
                      Verdict: {forensicsResult.verdict.replace(/_/g, " ")} (
                      {(forensicsResult.tamper_probability * 100).toFixed(1)}% Tamper Score)
                    </div>
                    <div className="text-xs opacity-80">
                      Structural Risk: {(forensicsResult.structural_risk * 100).toFixed(0)}% · ELA
                      Visual Risk: {(forensicsResult.visual_ela_risk * 100).toFixed(0)}% · Mode:{" "}
                      {forensicsResult.inference_mode}
                    </div>
                  </div>
                </div>
                <span className="rounded-full bg-white/80 px-3 py-1 text-xs font-semibold text-slate-800">
                  {forensicsResult.latency_ms} ms · {forensicsResult.bounding_boxes.length} ELA
                  region(s)
                </span>
              </div>

              {/* Side-by-side Original vs ELA Heatmap */}
              <div className="grid gap-6 md:grid-cols-2">
                <div>
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Rendered Page 1
                  </div>
                  {forensicsResult.original_preview_b64 && (
                    <img
                      src={`data:image/png;base64,${forensicsResult.original_preview_b64}`}
                      alt="Rendered PDF Page"
                      className="w-full rounded-xl border border-slate-200"
                    />
                  )}
                </div>
                <div>
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Error Level Analysis (ELA) Residual Heatmap
                  </div>
                  {forensicsResult.heatmap_b64 && (
                    <img
                      src={`data:image/png;base64,${forensicsResult.heatmap_b64}`}
                      alt="ELA Heatmap Overlay"
                      className="w-full rounded-xl border border-slate-200"
                    />
                  )}
                </div>
              </div>

              {/* Expandable Audit Details */}
              <details open className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs">
                <summary className="cursor-pointer font-semibold text-slate-800">
                  PDF Structural &amp; Metadata Audit ({forensicsResult.metadata_flags.length}{" "}
                  flags · {forensicsResult.eof_markers} %%EOF marker(s))
                </summary>
                <div className="mt-3 space-y-2">
                  <div className="font-mono text-[11px] text-slate-600">
                    SHA-256: {forensicsResult.doc_sha256_hash}
                  </div>
                  {forensicsResult.metadata_flags.length === 0 ? (
                    <div className="text-emerald-700">No structural anomalies detected.</div>
                  ) : (
                    <ul className="list-disc space-y-1 pl-5 text-red-700">
                      {forensicsResult.metadata_flags.map((flag, i) => (
                        <li key={i} className="font-mono">
                          {flag}
                        </li>
                      ))}
                    </ul>
                  )}
                  <pre className="mt-2 overflow-auto rounded-lg bg-white p-2.5 font-mono text-[11px] text-slate-700">
                    {JSON.stringify(forensicsResult.pdf_metadata, null, 2)}
                  </pre>
                </div>
              </details>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function VerifyPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-500">Loading verifier...</div>}>
      <VerifyContent />
    </Suspense>
  );
}

