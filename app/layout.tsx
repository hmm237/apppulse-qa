import type { Metadata } from "next";
import { Analytics } from "@vercel/analytics/next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AppPulse QA — Instant Web Audit & AI Fix Prompts",
  description:
    "Open-source, zero-install static quality gate for AI-generated and indie web apps. Check secrets, security headers, mobile UX, and accessibility basics."
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        {children}
        <Analytics />
      </body>
    </html>
  );
}
