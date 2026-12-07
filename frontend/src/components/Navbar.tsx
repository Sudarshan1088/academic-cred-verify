"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, GraduationCap, Building2, FileSearch } from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: ShieldCheck },
  { href: "/admin", label: "Admin Governance", icon: Building2 },
  { href: "/student", label: "Student Wallet", icon: GraduationCap },
  { href: "/verify", label: "Employer Verifier", icon: FileSearch },
];

export function Navbar() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
      <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6">
        <Link href="/" className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-sm">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-900">
              SKN SITS Credential Trust
            </div>
            <div className="text-xs text-slate-500">
              Polygon Amoy · Zero-PII Merkle &amp; AI Forensics
            </div>
          </div>
        </Link>

        <nav className="flex items-center gap-1 sm:gap-2">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                  active
                    ? "bg-indigo-50 text-indigo-700"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span className="hidden md:inline">{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}

