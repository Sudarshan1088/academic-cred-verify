"use client";

import { useCallback, useEffect, useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  Fuel,
  GraduationCap,
  Link2,
  ShieldCheck,
} from "lucide-react";
import {
  api,
  type CreateDisclosureResponseDTO,
  type StudentCredentialDTO,
  type UserDTO,
} from "@/lib/api";
import { getSponsoredAccountStatus } from "@/lib/aa";

const DEMO_STUDENTS = [
  { email: "aarav.kulkarni@sknsits.edu.in", label: "Aarav Kulkarni (B.E. Comp Engg)" },
  { email: "sneha.desai@sknsits.edu.in", label: "Sneha Desai (B.E. IT)" },
];

export default function StudentPage() {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserDTO | null>(null);
  const [emailInput, setEmailInput] = useState("aarav.kulkarni@sknsits.edu.in");
  const [credentials, setCredentials] = useState<StudentCredentialDTO[]>([]);
  const [selectedCredId, setSelectedCredId] = useState<string>("");
  const [selectedKeys, setSelectedKeys] = useState<string[]>([
    "full_name",
    "degree",
    "graduation_year",
    "institution",
  ]);
  const [ttlHours, setTtlHours] = useState(72);
  const [disclosure, setDisclosure] = useState<CreateDisclosureResponseDTO | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadCredentials = useCallback(async (authToken: string) => {
    setLoading(true);
    try {
      const list = await api.getStudentCredentials(authToken);
      setCredentials(list);
      if (list.length > 0) {
        setSelectedCredId(list[0].id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load credentials");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const saved = localStorage.getItem("acv_student_token");
    const savedUser = localStorage.getItem("acv_student_user");
    if (saved && savedUser) {
      setToken(saved);
      setUser(JSON.parse(savedUser));
      loadCredentials(saved);
    }
  }, [loadCredentials]);

  async function handleLogin(email: string) {
    setError(null);
    setLoading(true);
    try {
      const res = await api.login({ email, dev_role: "STUDENT" });
      localStorage.setItem("acv_student_token", res.access_token);
      localStorage.setItem("acv_student_user", JSON.stringify(res.user));
      setToken(res.access_token);
      setUser(res.user);
      await loadCredentials(res.access_token);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Login failed");
      setLoading(false);
    }
  }

  function handleLogout() {
    localStorage.removeItem("acv_student_token");
    localStorage.removeItem("acv_student_user");
    setToken(null);
    setUser(null);
    setCredentials([]);
    setDisclosure(null);
  }

  function toggleClaim(key: string) {
    setSelectedKeys((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  }

  async function handleGenerateProof() {
    if (!token || !selectedCredId || selectedKeys.length === 0) return;
    setError(null);
    setLoading(true);
    try {
      const res = await api.createDisclosure(token, selectedCredId, selectedKeys, ttlHours);
      setDisclosure(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to generate disclosure proof");
    } finally {
      setLoading(false);
    }
  }

  function copyText(label: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(null), 1800);
  }

  if (!token || !user) {
    return (
      <div className="mx-auto max-w-xl rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
            <GraduationCap className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-900">Student Credential Wallet</h1>
            <p className="text-sm text-slate-500">
              Sign in with your institutional email — zero seed phrases or gas fees required.
            </p>
          </div>
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
            {error}
          </div>
        )}

        <div className="mt-6 space-y-3">
          <label className="block text-xs font-medium text-slate-700">Institutional Email</label>
          <div className="flex gap-2">
            <input
              type="email"
              value={emailInput}
              onChange={(e) => setEmailInput(e.target.value)}
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            <button
              onClick={() => handleLogin(emailInput)}
              disabled={loading}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
            >
              Sign In
            </button>
          </div>
        </div>

        <div className="mt-5 border-t border-slate-200 pt-4">
          <div className="text-xs font-medium text-slate-500">Quick Demo Logins:</div>
          <div className="mt-2 flex flex-wrap gap-2">
            {DEMO_STUDENTS.map((s) => (
              <button
                key={s.email}
                onClick={() => handleLogin(s.email)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-indigo-300 hover:bg-indigo-50"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  }

  const aaStatus = getSponsoredAccountStatus(user.smart_account_addr);
  const activeCred = credentials.find((c) => c.id === selectedCredId) || credentials[0];

  return (
    <div className="space-y-8">
      {/* Header + Gasless ERC-4337 Badge */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold text-slate-900">
              Welcome, {user.display_name || user.email}
            </h1>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700">
              <Fuel className="h-3.5 w-3.5" />
              Gas Sponsored by University Paymaster
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Smart Account:{" "}
            <code className="font-mono text-slate-700">{aaStatus.smartAccountAddress}</code> ·
            PRN: <span className="font-medium text-slate-700">{user.prn_number || "N/A"}</span>
          </p>
        </div>
        <button
          onClick={handleLogout}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          Sign Out
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}

      {credentials.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center text-sm text-slate-500">
          No academic credentials have been issued to {user.email} yet. Ask an Admin Signer to stage
          and approve your credential in the 3-of-5 Governance Portal.
        </div>
      ) : (
        <div className="grid gap-6 lg:grid-cols-12">
          {/* Selective Disclosure Claim Picker */}
          <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-6">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  {activeCred.program_name} ({activeCred.cohort_year})
                </h2>
                <p className="text-xs text-slate-500">
                  Status:{" "}
                  <span
                    className={`font-semibold ${
                      activeCred.status === "ACTIVE" ? "text-emerald-700" : "text-amber-700"
                    }`}
                  >
                    {activeCred.status}
                  </span>{" "}
                  · Merkle Root:{" "}
                  <code className="font-mono">{activeCred.merkle_root.slice(0, 14)}...</code>
                </p>
              </div>
              <ShieldCheck className="h-6 w-6 text-indigo-600" />
            </div>

            <div className="mt-5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                Selective Disclosure Picker
              </div>
              <p className="mt-0.5 text-xs text-slate-500">
                Unchecked claims and their salts are omitted from the cryptographic proof.
              </p>

              <div className="mt-3 space-y-2">
                {activeCred.claims.map((claim) => {
                  const checked = selectedKeys.includes(claim.claim_key);
                  return (
                    <label
                      key={claim.claim_key}
                      className={`flex cursor-pointer items-center justify-between rounded-lg border p-3 transition ${
                        checked
                          ? "border-indigo-300 bg-indigo-50/50"
                          : "border-slate-200 bg-slate-50"
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleClaim(claim.claim_key)}
                          className="h-4 w-4 rounded border-slate-300 text-indigo-600"
                        />
                        <div>
                          <div className="text-xs font-semibold uppercase text-slate-700">
                            {claim.claim_key.replace(/_/g, " ")}
                          </div>
                          <div className="text-sm font-medium text-slate-900">
                            {claim.claim_value}
                          </div>
                        </div>
                      </div>
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500">
                        {checked ? (
                          <>
                            <Eye className="h-3.5 w-3.5 text-indigo-600" /> Disclosed
                          </>
                        ) : (
                          <>
                            <EyeOff className="h-3.5 w-3.5 text-slate-400" /> Hidden
                          </>
                        )}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4">
              <div className="flex items-center gap-2 text-xs text-slate-600">
                <span>Link TTL:</span>
                <select
                  value={ttlHours}
                  onChange={(e) => setTtlHours(Number(e.target.value))}
                  className="rounded-md border border-slate-300 px-2 py-1 text-xs"
                >
                  <option value={24}>24 Hours</option>
                  <option value={72}>72 Hours</option>
                  <option value={168}>7 Days</option>
                </select>
              </div>
              <button
                onClick={handleGenerateProof}
                disabled={loading || activeCred.status !== "ACTIVE" || selectedKeys.length === 0}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700 disabled:opacity-50"
              >
                Generate Proof Link &amp; QR Code
              </button>
            </div>
          </div>

          {/* Generated QR + W3C VC 2.0 Preview */}
          <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-6">
            <h2 className="text-base font-semibold text-slate-900">
              W3C Verifiable Credential v2.0 Export
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Share the QR code, time-bound verification link, or JSON proof with any employer.
            </p>

            {!disclosure ? (
              <div className="mt-8 rounded-xl border border-dashed border-slate-300 bg-slate-50 p-10 text-center text-xs text-slate-500">
                Select the fields you wish to share on the left and click{" "}
                <strong>Generate Proof Link &amp; QR Code</strong>.
              </div>
            ) : (
              <div className="mt-5 space-y-5">
                <div className="flex flex-col items-center gap-4 rounded-xl border border-slate-200 bg-slate-50 p-5 sm:flex-row">
                  <div className="rounded-lg bg-white p-3 shadow-sm">
                    <QRCodeSVG value={disclosure.verify_url} size={136} />
                  </div>
                  <div className="flex-1 space-y-2 text-xs">
                    <div className="font-semibold text-slate-800">Time-Bound Share Link</div>
                    <div className="break-all rounded-md border border-slate-200 bg-white p-2 font-mono text-[11px] text-slate-700">
                      {disclosure.verify_url}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        onClick={() => copyText("link", disclosure.verify_url)}
                        className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white"
                      >
                        {copied === "link" ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Link2 className="h-3.5 w-3.5" />
                        )}
                        {copied === "link" ? "Copied Link" : "Copy Link"}
                      </button>
                      <button
                        onClick={() =>
                          copyText("json", JSON.stringify(disclosure.vc_payload, null, 2))
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
                      >
                        {copied === "json" ? (
                          <Check className="h-3.5 w-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        {copied === "json" ? "Copied VC JSON" : "Copy W3C VC JSON"}
                      </button>
                    </div>
                  </div>
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between text-xs font-medium text-slate-600">
                    <span>Signed W3C VCDM 2.0 JSON-LD Preview</span>
                    <span className="text-emerald-700">
                      Hidden fields cryptographically absent
                    </span>
                  </div>
                  <pre className="max-h-72 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
                    {JSON.stringify(disclosure.vc_payload, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

