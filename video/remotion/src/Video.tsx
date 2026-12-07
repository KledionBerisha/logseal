import React from "react";
import { AbsoluteFill, interpolate, Sequence, spring, useCurrentFrame, useVideoConfig, Easing } from "remotion";
import { agentLinesUpTo, data, ev, stateAt } from "./data";
import {
  Background, C, Callout, Caption, Crop, Dash, fadeIn, SceneTag, Terminal, TermLine, typed, Window,
} from "./components";

export const FPS = 30;
export const DURATION_S = 111;
const s = (sec: number) => Math.round(sec * FPS);

// Piecewise-linear map from scene frame to capture time.
const mapT = (f: number, frames: number[], times: number[]) =>
  interpolate(f, frames, times, { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

const shortIds = (l: string) =>
  l.replace(/(0x[0-9a-fA-F]{6})[0-9a-fA-F]{20,}/g, "$1…")
    .replace(/^\d{4}-\d\d-\d\d (\d\d:\d\d:\d\d),\d+ /, "$1 ").replace("logseal.agent: ", "");

const agentTerm = (t: number): TermLine[] =>
  agentLinesUpTo(t).map(({ line }) => ({
    text: shortIds(line),
    color: /ALERT|CRITICAL|modified|ERROR/.test(line) ? C.bad : /sealed batch/.test(line) ? "#9be9b9" : "#aab3c0",
  }));

const LEFT = { x: 60, y: 100, w: 1130, h: 740 };
const RIGHT_X = 1220, RIGHT_W = 640;
const DASH_CROP: Crop = { x: 30, y: 110, w: 2100 };

const Badge: React.FC = () => (
  <div style={{ position: "absolute", right: 60, top: 38, fontFamily: C.sans, fontSize: 18, color: C.dim,
    border: `1px solid ${C.line}`, borderRadius: 999, padding: "6px 14px", background: "rgba(15,18,22,.7)" }}>
    <span style={{ color: C.ok }}>●</span>&nbsp; Real run · Compellio Registry API (dcap-web v0.0.9) · local EVM chain
  </div>
);

// ---------- Scene 1: title + green dashboard ----------
const Intro: React.FC = () => {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  const titleOut = interpolate(f, [s(4), s(4.6)], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const dashIn = fadeIn(f, s(4.2), 15);
  const zoom = interpolate(f, [s(4.2), s(15)], [1, 1.06]);
  const sp = spring({ frame: f, fps, config: { damping: 18 } });
  return (
    <AbsoluteFill>
      <AbsoluteFill style={{ opacity: titleOut, justifyContent: "center", alignItems: "center", fontFamily: C.sans }}>
        <div style={{ transform: `translateY(${(1 - sp) * 30}px)`, opacity: sp, textAlign: "center" }}>
          <div style={{ fontSize: 30, color: C.accent, fontWeight: 600, letterSpacing: 3 }}>BLOCKJUMP OIC 2026 · CHALLENGE 3 · CYBERSECURITY</div>
          <div style={{ fontSize: 150, fontWeight: 800, color: C.fg, letterSpacing: -3, marginTop: 10 }}>
            Log<span style={{ color: C.ok }}>Seal</span></div>
          <div style={{ fontSize: 44, color: "#c4cad3", marginTop: 6 }}>Tamper-evident audit logs, anchored with the Compellio Registry API</div>
        </div>
      </AbsoluteFill>
      <div style={{ opacity: dashIn }}>
        <Window x={160} y={110} w={1600} h={760} title="localhost:8090  ·  LogSeal dashboard" url>
          <div style={{ position: "absolute", inset: 0, transform: `scale(${zoom})`, transformOrigin: "30% 20%" }}>
            <Dash t={ev("ready") + 8} w={1600} crop={DASH_CROP} />
          </div>
        </Window>
        <Badge />
      </div>
    </AbsoluteFill>
  );
};

// ---------- Scene 2: how sealing works ----------
const Flow: React.FC<{ start: number }> = ({ start }) => {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  const steps = [
    ["20 new log lines", "auth.log on the server"],
    ["SHA-256 per line → Merkle root", "only hashes, no log content"],
    ["New TAR version vN", "Compellio Registry API, profile-validated"],
    ["Checksum anchored on-chain", "TAR smart contract · getChecksum(vN)"],
  ];
  return (
    <div style={{ position: "absolute", left: RIGHT_X, top: 470, width: RIGHT_W, fontFamily: C.sans }}>
      {steps.map(([a, b], i) => {
        const p = spring({ frame: f - start - i * 22, fps, config: { damping: 16 } });
        return (
          <div key={i} style={{ opacity: p, transform: `translateX(${(1 - p) * 40}px)` }}>
            <div style={{ background: C.panel, border: `1px solid ${i === 3 ? C.ok + "88" : "#2c3440"}`, borderRadius: 10,
              padding: "10px 18px" }}>
              <div style={{ fontSize: 25, fontWeight: 700, color: i === 3 ? C.ok : C.fg }}>{a}</div>
              <div style={{ fontSize: 18, color: C.dim }}>{b}</div>
            </div>
            {i < 3 && <div style={{ textAlign: "center", color: C.dim, fontSize: 20, lineHeight: "26px" }}>↓</div>}
          </div>
        );
      })}
    </div>
  );
};

const HowItWorks: React.FC = () => {
  const f = useCurrentFrame();
  const r = ev("ready");
  const first = data.states[0]?.t ?? r - 20;
  const t = mapT(f, [0, s(20)], [Math.max(first, r - 16), r + 10]);
  return (
    <AbsoluteFill>
      <SceneTag n="1" text="An agent seals every batch of log lines" />
      <Badge />
      <Window {...LEFT} title="localhost:8090  ·  LogSeal dashboard" url><Dash t={t} w={LEFT.w} crop={DASH_CROP} /></Window>
      <Window x={RIGHT_X} y={100} w={RIGHT_W} h={350} title="$ docker compose logs -f agent">
        <Terminal lines={agentTerm(t)} fontSize={15} pad={14} />
      </Window>
      <Flow start={s(3)} />
    </AbsoluteFill>
  );
};

// ---------- Scenes 3 and 4: attack ----------
const INTRUDE_CMD = "docker compose exec simulator python scripts/attack.py /logs/auth.log intrude";
const COVER_CMD = "docker compose exec simulator python scripts/attack.py /logs/auth.log cover";

const attackerLines = (f: number, cmd: string, start: number, outAt: number, out: string, prev: TermLine[] = []): TermLine[] => [
  ...prev,
  { text: "attacker@web-01:~$ " + typed(cmd, f, start), color: C.fg },
  ...(f >= outAt ? out.trim().split("\n").map((l) => ({ text: l, color: C.warn, bold: true })) : []),
];

const Intrude: React.FC = () => {
  const f = useCurrentFrame();
  const outAt = s(3);
  const t = mapT(f, [0, outAt, s(13)], [ev("intrude") - 2.5, ev("intrude"), ev("intrude_sealed") + 2]);
  const term = attackerLines(f, INTRUDE_CMD, s(0.6), outAt, data.intrude);
  const sealedT = data.states.find((x) => x.t >= ev("intrude_sealed"))?.t ?? ev("intrude_sealed");
  const sealed = t >= sealedT;
  const sealedFrame = Math.round(interpolate(sealedT, [ev("intrude"), ev("intrude_sealed") + 2], [outAt, s(13)]));
  const v = stateAt(sealedT).versions;
  // Tile position of the newest batch in the dashboard grid (8 per row), in window px.
  const k = 0.538, col = (v - 1) % 8, row = Math.floor((v - 1) / 8);
  const tile = { x: (73 - 30 + col * 235) * k, y: (376 + row * 147 - 110) * k, w: 240 * k, h: 132 * k };
  return (
    <AbsoluteFill>
      <SceneTag n="2" text="An attacker breaks in" />
      <Badge />
      <Window {...LEFT} title="localhost:8090  ·  LogSeal dashboard" url>
        <Dash t={t} w={LEFT.w} crop={DASH_CROP} />
        <Callout {...tile} label={`v${v}: the intrusion is now sealed on-chain`} at={sealedFrame} color={C.ok} labelPos="bottom" />
      </Window>
      <Window x={RIGHT_X} y={100} w={RIGHT_W} h={330} title="attacker shell" glow={C.warn}>
        <Terminal lines={term} fontSize={18} />
      </Window>
      <Window x={RIGHT_X} y={450} w={RIGHT_W} h={390} title="$ docker compose logs -f agent" glow={sealed ? C.ok : undefined}>
        <Terminal lines={agentTerm(t)} fontSize={15} pad={14} />
      </Window>
    </AbsoluteFill>
  );
};

const Cover: React.FC = () => {
  const f = useCurrentFrame();
  const outAt = s(2.6);
  const det = ev("detected");
  const t = mapT(f, [0, outAt, outAt + (det - ev("cover")) * FPS + s(1), s(20)],
    [ev("cover") - 2, ev("cover"), det + 1, det + 6]);
  const prev = attackerLines(9999, INTRUDE_CMD, 0, 0, data.intrude);
  const term = attackerLines(f, COVER_CMD, s(0.4), outAt, data.cover, prev);
  // After detection, the browser grows and zooms into the findings.
  const zoomStart = s(8.5);
  const z = interpolate(f, [zoomStart, zoomStart + s(1.4)], [0, 1], {
    extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: Easing.inOut(Easing.cubic) });
  const w = LEFT.w + z * (1800 - LEFT.w);
  const crop: Crop = {
    x: DASH_CROP.x + z * (Z.x - DASH_CROP.x), y: DASH_CROP.y + z * (Z.y - DASH_CROP.y), w: DASH_CROP.w + z * (Z.w - DASH_CROP.w),
  };
  return (
    <AbsoluteFill>
      <SceneTag n="3" text="…and tries to cover their tracks" />
      <Badge />
      <div style={{ opacity: 1 - z }}>
        <Window x={RIGHT_X} y={100} w={RIGHT_W} h={740} title="attacker shell" glow={C.warn}>
          <Terminal lines={term} fontSize={18} />
        </Window>
      </div>
      <Window x={LEFT.x} y={LEFT.y} w={w} h={LEFT.h} title="localhost:8090  ·  LogSeal dashboard" url
        glow={t >= det ? C.bad : undefined}>
        <Dash t={t} w={w} crop={crop} />
        {CALLOUTS.map((c, i) => (
          <Callout key={i} {...c} at={zoomStart + s(1.6) + i * s(0.8)} />
        ))}
      </Window>
    </AbsoluteFill>
  );
};

// Zoom target (image px) and callouts (window px at full zoom): tuned to the real capture.
import tune from "../public/tune.json";
const Z: Crop = tune.zoom;
const CALLOUTS: { x: number; y: number; w: number; h: number; label: string; labelPos?: "top" | "bottom"; color?: string }[] = tune.callouts as any;

// ---------- Scene 5: independent verifier ----------
const VERIFY_SHOWN = "docker compose exec agent logseal verify /logs/auth.log --state /state/31337/state.json";
const Verify: React.FC = () => {
  const f = useCurrentFrame();
  const out = data.verify.replace(/\s+$/, "").split("\n").map((l) => shortIds(l));
  const startOut = s(2.6);
  const n = Math.floor(interpolate(f, [startOut, startOut + s(3.5)], [0, out.length], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }));
  const lines: TermLine[] = [
    { text: "analyst@laptop:~/logseal$ " + typed(VERIFY_SHOWN, f, s(0.3), 50), color: C.fg },
    ...out.slice(0, n).map((l) => ({ text: l, bold: /FAILED|VERIFIED/.test(l), bg: /FAILED/.test(l) && f > s(7) ? "rgba(229,72,77,.18)" : undefined })),
  ];
  if (n >= out.length) lines.push({ text: `analyst@laptop:~/logseal$ echo $?  →  exit code ${data.verifyExit}`, color: C.dim });
  return (
    <AbsoluteFill>
      <SceneTag n="4" text="Independent verification against the smart contract" />
      <Badge />
      <Window x={60} y={100} w={1800} h={740} title="analyst terminal · logseal verify">
        <Terminal lines={lines} fontSize={out.length > 24 ? 16 : 20} pad={16} maxLines={40} top lineHeight={out.length > 24 ? 1.3 : 1.45} />
      </Window>
    </AbsoluteFill>
  );
};

// ---------- Scene 6: wrap-up ----------
const Outro: React.FC = () => {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  const items: [string, string][] = [
    ["One command", "docker compose up -d: Registry API, chain, agent, dashboard"],
    ["Private by design", "only per-line hashes and Merkle roots leave the server"],
    ["Trust the chain, not the server", "checksums read straight from the TAR contract"],
    ["Built for compliance", "evidence-grade logs for banks, telecoms, public bodies (NIS2)"],
  ];
  return (
    <AbsoluteFill style={{ fontFamily: C.sans }}>
      <div style={{ position: "absolute", left: 120, top: 110, fontSize: 92, fontWeight: 800, color: C.fg, letterSpacing: -2,
        opacity: fadeIn(f, 0, 12) }}>Log<span style={{ color: C.ok }}>Seal</span></div>
      <div style={{ position: "absolute", left: 124, top: 230, fontSize: 32, color: "#c4cad3", opacity: fadeIn(f, 6, 12) }}>
        Make log tampering impossible to hide.</div>
      {items.map(([a, b], i) => {
        const p = spring({ frame: f - 15 - i * 12, fps, config: { damping: 16 } });
        return (
          <div key={i} style={{ position: "absolute", left: 120, top: 320 + i * 112, opacity: p,
            transform: `translateX(${(1 - p) * 40}px)`, display: "flex", gap: 22, alignItems: "flex-start" }}>
            <div style={{ width: 14, height: 14, borderRadius: 7, background: C.ok, marginTop: 16 }} />
            <div>
              <div style={{ fontSize: 36, fontWeight: 700, color: C.fg }}>{a}</div>
              <div style={{ fontSize: 26, color: C.dim }}>{b}</div>
            </div>
          </div>
        );
      })}
      <Window x={1180} y={150} w={640} h={560} title="localhost:8090" url opacity={fadeIn(f, 20, 15)}>
        <Dash t={ev("detected") + 6} w={640} crop={{ x: 30, y: 110, w: 1600 }} />
      </Window>
      <div style={{ position: "absolute", left: 1180, top: 740, width: 640, textAlign: "center", opacity: fadeIn(f, 40, 15),
        fontFamily: C.mono, fontSize: 28, color: C.accent }}>github.com/KledionBerisha/logseal</div>
    </AbsoluteFill>
  );
};

// ---------- Captions (narration) ----------
const CAPS: [number, number, string][] = [
  [0.3, 4.9, "When attackers break into a server, they delete their traces from the logs."],
  [5.0, 9.4, "Afterwards, nobody can prove what happened."],
  [9.5, 14.9, "LogSeal makes log tampering impossible to hide, using the Compellio Registry API."],
  [15.1, 21.4, "An agent on the server seals every batch of log lines as a new version of a Token Asset Record."],
  [21.5, 28.4, "Each record holds a hash for every line, and the Registry anchors its checksum in a smart contract."],
  [28.5, 34.9, "Only hashes leave the server. The log content stays private."],
  [35.1, 42.4, "Now an attacker logs in as root from an outside IP and copies our customer database."],
  [42.5, 49.9, "The agent seals these lines like any others, within seconds."],
  [50.1, 55.9, "Then the attacker covers their tracks: they delete their two login lines…"],
  [56.0, 61.4, "…and edit another line so that an innocent admin looks responsible."],
  [61.5, 69.9, "__DETECT__"],
  [70.1, 75.9, "The verifier trusts nothing on the server and nothing in the Registry's storage."],
  [76.0, 82.9, "It re-hashes every record and compares it with the checksum read directly from the smart contract."],
  [83.0, 89.9, "So even if someone edits the Registry's own files, the mismatch shows up."],
  [90.1, 96.9, "LogSeal runs with one docker compose command, on a local chain or on Etherlink."],
  [97.0, 104.4, "It gives banks, telecoms and public institutions the evidence-grade logs that NIS2-style rules require."],
  [104.5, 110.7, "The code is on GitHub."],
];

export const LogSealDemo: React.FC = () => {
  const detect = "Within two seconds the dashboard shows which lines were deleted, which one was edited, and in which sealed version.";
  return (
    <AbsoluteFill style={{ background: C.bg }}>
      <Background />
      <Sequence from={0} durationInFrames={s(15)}><Intro /></Sequence>
      <Sequence from={s(15)} durationInFrames={s(20)}><HowItWorks /></Sequence>
      <Sequence from={s(35)} durationInFrames={s(15)}><Intrude /></Sequence>
      <Sequence from={s(50)} durationInFrames={s(20)}><Cover /></Sequence>
      <Sequence from={s(70)} durationInFrames={s(20)}><Verify /></Sequence>
      <Sequence from={s(90)} durationInFrames={s(21)}><Outro /></Sequence>
      {CAPS.map(([a, b, text], i) => <Caption key={i} from={s(a)} to={s(b)} text={text === "__DETECT__" ? detect : text} />)}
    </AbsoluteFill>
  );
};
