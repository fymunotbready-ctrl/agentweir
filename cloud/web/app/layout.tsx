export const metadata = {
  title: "AgentWeir Cloud",
  description: "Audit logs and policy management for AI agents",
};

import "./globals.css";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
