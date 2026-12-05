/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  turbopack: {
    // Use this folder as the project root, so Next.js does not pick up
    // lockfiles from parent folders.
    root: import.meta.dirname,
  },
};

export default nextConfig;
