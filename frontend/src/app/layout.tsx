import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'FelconSec AI — Offensive Security Platform',
  description: 'Enterprise-grade AI penetration testing platform with Hermes-powered agent orchestration.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-surface-950 text-surface-100 antialiased min-h-screen">
        {children}
      </body>
    </html>
  );
}
