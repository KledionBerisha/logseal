import raw from "../public/data.json";

export type DashState = { t: number; png: string; versions: number; ok: boolean; findings: string[] };
export type Capture = {
  events: Record<string, number>;
  states: DashState[];
  agent: { t: number; line: string }[];
  intrude: string; cover: string; verifyCmd: string; verify: string; verifyExit: number | null;
  authTail: string;
  final: any;
};
export const data = raw as unknown as Capture;
export const ev = (k: string) => data.events[k] ?? 0;

/** Dashboard screenshot that was on screen at capture time t. */
export const stateAt = (t: number): DashState => {
  let s = data.states[0];
  for (const x of data.states) if (x.t <= t) s = x;
  return s;
};

/** Agent log lines with useful content, up to capture time t. */
export const agentLinesUpTo = (t: number) =>
  data.agent.filter((l) => l.t <= t && l.line.trim() && !/HTTP Request|urllib3|httpx/.test(l.line));
