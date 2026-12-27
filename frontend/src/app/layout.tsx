import "@fontsource-variable/schibsted-grotesk";
import "@fontsource/spectral/300.css";
import "@fontsource/spectral/300-italic.css";
import "@fontsource/spline-sans-mono/400.css";
import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberInvestigator",
  description: "Turn a huge log file into the story of a break-in, with proof for every step.",
};
export const viewport: Viewport = { themeColor: "#070a12", colorScheme: "dark" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
