"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  FileSearch,
  GraduationCap,
  Lock,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

export default function HomePage() {
  const router = useRouter();
  const [tokenInput, setTokenInput] = useState("");

  function handleQuickVerify(e: React.FormEvent) {
    e.preventDefault();
    if (!tokenInput.trim()) return;
    const raw = tokenInput.trim();
    const token = raw.includes("token=") ? raw.split("token=").pop()?.split("&")[0] || raw : raw;
    router.push(`/verify?token=${encodeURIComponent(token)}`);
  }

  return (
    <div className="space-y-12">
      {/* Hero */}
      <section className="rounded-2xl border border-slate-200 bg-white p-8 shadow-sm lg:p-12">
        <div className="grid gap-10 lg:grid-cols-12 lg:items-center">
          <div className="space-y-6 lg:col-span-7">
            <div className="inline-flex items-center gap-2 rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              <ShieldCheck className="h-3.5 w-3.5" />
              SKN Sinhgad Institute of Technology and Science · Polygon Amoy (80002)
            </div>
            <h1 className="text-3xl font-bold tracking-tight text-slate-900 sm:text-4xl">
              Privacy-Preserving Academic Credentials &amp; AI Document Forensics
            </h1>
            <p className="max-w-2xl text-base leading-relaxed text-slate-600">
              Cryptographically verifiable W3C Verifiable Credentials v2.0 anchored via per-student
              salted Merkle roots and governed by a 3-of-5 institutional Safe Multi-Sig — paired with
              stateless Error Level Analysis (ELA) forensics for legacy PDF transcripts.
            </p>
            <div className="flex flex-wrap gap-3">
              <Link
                href="/verify"
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700"
              >
                Open Verifier Portal
                <ArrowRight className="h-4 w-4" />
              </Link>
              <Link
                href="/student"
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-700 hover:bg-slate-50"
              >
                Student Dashboard
              </Link>
              <Link
                href="/admin"
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-700 hover:bg-slate-50"
              >
                3-of-5 Admin Console
              </Link>
            </div>
          </div>

          {/* Quick Verifier Card */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-6 lg:col-span-5">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-700">
              Instant Credential Check
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Paste a student share link or disclosure token to verify on-chain in under 3 seconds.
            </p>
            <form onSubmit={handleQuickVerify} className="mt-4 space-y-3">
              <input
                type="text"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste share link or token..."
                className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-200"
              />
              <button
                type="submit"
                className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800"
              >
                Verify Cryptographic Proof
              </button>
            </form>
            <div className="mt-4 border-t border-slate-200 pt-4">
              <Link
                href="/verify?tab=forensics"
                className="flex items-center justify-between text-xs font-medium text-indigo-700 hover:text-indigo-800"
              >
                <span>Need to inspect a legacy scanned PDF transcript?</span>
                <span className="inline-flex items-center gap-1">
                  Run AI ELA <ArrowRight className="h-3.5 w-3.5" />
                </span>
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Architecture Pillars */}
      <section className="grid gap-6 md:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
            <Building2 className="h-5 w-5" />
          </div>
          <h3 className="mt-4 text-base font-semibold text-slate-900">
            3-of-5 Safe Multi-Sig Governance
          </h3>
          <p className="mt-2 text-sm text-slate-600">
            Zero single-admin key risk. Batch issuances and revocations require 3 approvals across the
            Registrar, Dean, Controller of Exams, Principal, and Compliance Officer.
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-50 text-emerald-600">
            <Lock className="h-5 w-5" />
          </div>
          <h3 className="mt-4 text-base font-semibold text-slate-900">
            Zero-PII &amp; Selective Disclosure
          </h3>
          <p className="mt-2 text-sm text-slate-600">
            Only 32-byte salted Merkle roots touch Polygon. Students prove their degree and graduation
            year without exposing CGPA or PRN — backed by GDPR Art. 17 erasure.
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-amber-50 text-amber-600">
            <Sparkles className="h-5 w-5" />
          </div>
          <h3 className="mt-4 text-base font-semibold text-slate-900">
            Stateless 3-Stage AI Forensics
          </h3>
          <p className="mt-2 text-sm text-slate-600">
            Legacy PDFs are audited in RAM using pikepdf structural checks, OpenCV Error Level
            Analysis heatmaps, and ONNX Runtime tamper scoring — never saved to disk.
          </p>
        </div>
      </section>

      {/* Role Cards */}
      <section className="grid gap-4 sm:grid-cols-3">
        <Link
          href="/admin"
          className="group rounded-xl border border-slate-200 bg-white p-5 transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-900">University Admin Portal</span>
            <Building2 className="h-4 w-4 text-slate-400 group-hover:text-indigo-600" />
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            Stage cohort CSVs, inspect salted Merkle roots, collect 3/5 Safe signatures, or revoke.
          </p>
        </Link>

        <Link
          href="/student"
          className="group rounded-xl border border-slate-200 bg-white p-5 transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-900">Gasless Student Wallet</span>
            <GraduationCap className="h-4 w-4 text-slate-400 group-hover:text-indigo-600" />
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            Email login with ERC-4337 Paymaster sponsorship, claim picker, QR &amp; W3C VC 2.0 export.
          </p>
        </Link>

        <Link
          href="/verify"
          className="group rounded-xl border border-slate-200 bg-white p-5 transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-900">Employer &amp; Verifier</span>
            <FileSearch className="h-4 w-4 text-slate-400 group-hover:text-indigo-600" />
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            Verify Merkle JSON/QR proofs on-chain or run AI ELA tamper forensics on legacy PDFs.
          </p>
        </Link>
      </section>

      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-6 text-xs text-slate-500">
        <div className="flex items-center gap-1.5">
          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
          W3C Verifiable Credentials v2.0 · OpenZeppelin MerkleProof Parity · ERC-4337 Ready
        </div>
        <div>SKN Sinhgad Institute of Technology and Science, Lonavala</div>
      </footer>
    </div>
  );
}

