import type { NextConfig } from "next";

// Exported as static files and served by the API, so no Node server runs in production.
const nextConfig: NextConfig = { output: "export", images: { unoptimized: true } };

export default nextConfig;
