import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import "./site-redesign.css";
import "./workspace-redesign.css";

export const metadata: Metadata = {
  title: "Z-yron — Evidence-first Security Operations",
  description: "An open-source cybersecurity operations platform built around explicit authorization, specialist agent workflows, deterministic policy controls and human-verifiable evidence.",
  applicationName: "Z-yron",
  keywords: ["Z-yron","cybersecurity","AI security","security operations","application security","API security","evidence-first","open source"],
  robots: { index: true, follow: true },
  metadataBase: new URL("https://github.com/Abir-Ghosh-sudo/Z-yron"),
  openGraph: { title: "Z-yron — Evidence-first Security Operations", description: "See the whole attack surface. Prove every finding.", type: "website" },
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
