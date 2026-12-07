import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Z-yron — Autonomous Security Operations",
  description: "Autonomous security assessment. Deterministic scope enforcement. Evidence-led validation.",
  applicationName: "Z-yron",
  keywords: ["cybersecurity", "security assessment", "AI agents", "application security", "authorized testing"],
  robots: { index: true, follow: true },
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
