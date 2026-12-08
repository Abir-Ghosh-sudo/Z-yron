import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Z-yron — Omni AI Cybersecurity Platform",
  description: "An open-source omni AI cybersecurity platform. Autonomous agents assess applications, APIs, infrastructure, code and AI systems.",
  applicationName: "Z-yron",
  keywords: ["cybersecurity", "AI security", "autonomous pentesting", "application security", "API security", "cloud security", "open source"],
  robots: { index: true, follow: true },
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
