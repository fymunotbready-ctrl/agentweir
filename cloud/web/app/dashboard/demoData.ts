export type DemoEvent = {
  id: string;
  ts: string;
  type: string;
  decision: string;
  tool?: string;
  host?: string;
  reason: string;
};

export type DemoSession = {
  id: string;
  name: string;
  agent: string;
  event_count: number;
  hash_chain_valid: boolean;
  created_at: string;
  events: DemoEvent[];
};

export const demoSessions: DemoSession[] = [
  {
    id: "demo-1",
    name: "deploy-agent run 001",
    agent: "deploy-agent",
    event_count: 8,
    hash_chain_valid: true,
    created_at: "2026-12-01T09:12:00Z",
    events: [
      { id: "e1", ts: "2026-12-01T09:12:02Z", type: "net.connect", decision: "allow", host: "api.github.com", reason: "host allowed" },
      { id: "e2", ts: "2026-12-01T09:12:05Z", type: "tool.call", decision: "allow", tool: "read_file", reason: "not denied by policy" },
      { id: "e3", ts: "2026-12-01T09:12:09Z", type: "tool.call", decision: "deny", tool: "shell_exec", reason: "denied by policy (deny_tool)" },
      { id: "e4", ts: "2026-12-01T09:12:12Z", type: "tool.call", decision: "deny", tool: "payment_charge", reason: "approval denied or timed out" },
      { id: "e5", ts: "2026-12-01T09:12:15Z", type: "file.write", decision: "allow", reason: "write in watched dir" },
      { id: "e6", ts: "2026-12-01T09:12:20Z", type: "net.connect", decision: "deny", host: "exfil.example", reason: "host not in allowlist" },
      { id: "e7", ts: "2026-12-01T09:12:24Z", type: "tool.call", decision: "allow", tool: "read_file", reason: "not denied by policy" },
      { id: "e8", ts: "2026-12-01T09:12:30Z", type: "proc.exec", decision: "allow", reason: "command started" },
    ],
  },
  {
    id: "demo-2",
    name: "support-bot run 014",
    agent: "support-bot",
    event_count: 5,
    hash_chain_valid: true,
    created_at: "2026-12-02T14:02:00Z",
    events: [
      { id: "f1", ts: "2026-12-02T14:02:01Z", type: "net.connect", decision: "allow", host: "api.openai.com", reason: "host allowed" },
      { id: "f2", ts: "2026-12-02T14:02:04Z", type: "tool.call", decision: "allow", tool: "ticket_lookup", reason: "not denied by policy" },
      { id: "f3", ts: "2026-12-02T14:02:08Z", type: "tool.call", decision: "deny", tool: "refund_payment", reason: "approval denied or timed out" },
      { id: "f4", ts: "2026-12-02T14:02:11Z", type: "tool.call", decision: "allow", tool: "send_email", reason: "not denied by policy" },
      { id: "f5", ts: "2026-12-02T14:02:15Z", type: "net.connect", decision: "deny", host: "pastebin.com", reason: "host not in allowlist" },
    ],
  },
  {
    id: "demo-3",
    name: "research-agent run 003",
    agent: "research-agent",
    event_count: 4,
    hash_chain_valid: false,
    created_at: "2026-12-03T07:40:00Z",
    events: [
      { id: "g1", ts: "2026-12-03T07:40:01Z", type: "net.connect", decision: "allow", host: "api.anthropic.com", reason: "host allowed" },
      { id: "g2", ts: "2026-12-03T07:40:05Z", type: "tool.call", decision: "allow", tool: "web_search", reason: "not denied by policy" },
      { id: "g3", ts: "2026-12-03T07:40:09Z", type: "file.delete", decision: "allow", reason: "delete in watched dir" },
      { id: "g4", ts: "2026-12-03T07:40:12Z", type: "tool.call", decision: "deny", tool: "bash", reason: "denied by policy (deny_tool)" },
    ],
  },
  {
    id: "demo-4",
    name: "claude-code session 007",
    agent: "claude-code",
    event_count: 6,
    hash_chain_valid: true,
    created_at: "2026-12-04T11:00:00Z",
    events: [
      { id: "h1", ts: "2026-12-04T11:00:02Z", type: "net.connect", decision: "allow", host: "api.anthropic.com", reason: "host allowed" },
      { id: "h2", ts: "2026-12-04T11:00:05Z", type: "net.connect", decision: "deny", host: "169.254.169.254", reason: "private/internal address blocked" },
      { id: "h3", ts: "2026-12-04T11:00:09Z", type: "tool.call", decision: "allow", tool: "read_file", reason: "not denied by policy" },
      { id: "h4", ts: "2026-12-04T11:00:12Z", type: "tool.call", decision: "deny", tool: "shell_exec", reason: "denied by policy (deny_tool)" },
      { id: "h5", ts: "2026-12-04T11:00:15Z", type: "file.write", decision: "allow", reason: "write in watched dir" },
      { id: "h6", ts: "2026-12-04T11:00:20Z", type: "net.connect", decision: "deny", host: "pastebin.com", reason: "host not in allowlist" },
    ],
  },
];
