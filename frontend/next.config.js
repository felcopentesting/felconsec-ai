/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api'}/:path*`,
      },
      {
        source: '/ws',
        destination: `${process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8000/ws'}`,
      },
    ];
  },
};

module.exports = nextConfig;
