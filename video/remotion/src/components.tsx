import React from "react";
import { AbsoluteFill, Img, interpolate, spring, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import { stateAt } from "./data";

export const C = {
  bg: "#0b0e12", panel: "#151a21", line: "#262c35", fg: "#e6e9ee", dim: "#8b94a3",
  ok: "#2fbf71", bad: "#e5484d", warn: "#f5a524", accent: "#7cb7ff",
  sans: "Inter, system-ui, sans-serif", mono: "'JetBrains Mono', 'DejaVu Sans Mono', monospace",
};

export const fadeIn = (f: number, start = 0, len = 12) =>
  interpolate(f, [start, start + len], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

export const Background: React.FC = () => (
  <AbsoluteFill style={{ background: `radial-gradient(1200px 700px at 20% 0%, #14202e 0%, ${C.bg} 60%)` }} />
);

/** macOS-like window with a title or address bar. */
export const Window: React.FC<{
  x: number; y: number; w: number; h: number; title: string; url?: boolean; children: React.ReactNode;
  opacity?: number; glow?: string;
}> = ({ x, y, w, h, title, url, children, opacity = 1, glow }) => (
  <div style={{
    position: "absolute", left: x, top: y, width: w, height: h, opacity, borderRadius: 14, overflow: "hidden",
    background: C.panel, border: `1px solid ${glow ?? "#2c3440"}`,
    boxShadow: glow ? `0 0 0 2px ${glow}55, 0 30px 80px rgba(0,0,0,.55)` : "0 30px 80px rgba(0,0,0,.55)",
  }}>
    <div style={{ height: 44, display: "flex", alignItems: "center", gap: 8, padding: "0 16px", background: "#1c222b",
      borderBottom: `1px solid ${C.line}` }}>
      {["#ff5f57", "#febc2e", "#28c840"].map((c) => <div key={c} style={{ width: 13, height: 13, borderRadius: 7, background: c }} />)}
      <div style={{
        marginLeft: 16, flex: url ? 1 : undefined, fontFamily: url ? C.sans : C.mono, fontSize: 17, color: C.dim,
        background: url ? "#11151b" : "transparent", borderRadius: 8, padding: url ? "5px 14px" : 0,
      }}>{title}</div>
    </div>
    <div style={{ position: "absolute", top: 44, left: 0, right: 0, bottom: 0, overflow: "hidden" }}>{children}</div>
  </div>
);

export type Crop = { x: number; y: number; w: number };

/** Real dashboard screenshot at capture time t, cropped (image pixel coords, 2160px wide source). */
export const Dash: React.FC<{ t: number; w: number; crop?: Crop }> = ({ t, w, crop = { x: 0, y: 0, w: 2160 } }) => {
  const s = stateAt(t);
  const scale = w / crop.w;
  return (
    <Img src={staticFile(s.png)} style={{
      position: "absolute", left: -crop.x * scale, top: -crop.y * scale, width: 2160 * scale,
    }} />
  );
};

const ANSI: Record<string, React.CSSProperties> = {
  "31": { color: C.bad }, "32": { color: C.ok }, "33": { color: C.warn }, "2": { opacity: 0.55 }, "0": {},
  "1": { fontWeight: 700 },
};

/** Render one line containing simple ANSI SGR codes. */
export const AnsiLine: React.FC<{ text: string }> = ({ text }) => {
  const parts: React.ReactNode[] = [];
  let style: React.CSSProperties = {};
  const re = /\x1b\[([0-9;]*)m/g;
  let last = 0, m: RegExpExecArray | null, i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(<span key={i++} style={style}>{text.slice(last, m.index)}</span>);
    const code = m[1] || "0";
    style = code === "0" ? {} : { ...style, ...(ANSI[code] ?? {}) };
    last = re.lastIndex;
  }
  if (last < text.length) parts.push(<span key={i++} style={style}>{text.slice(last)}</span>);
  return <>{parts.length ? parts : " "}</>;
};

export type TermLine = { text: string; color?: string; bold?: boolean; bg?: string };

export const Terminal: React.FC<{ lines: TermLine[]; fontSize?: number; maxLines?: number; pad?: number; lineHeight?: number; top?: boolean }> = ({
  lines, fontSize = 19, maxLines = 40, pad = 18, lineHeight = 1.45, top = false,
}) => {
  const shown = lines.slice(-maxLines);
  return (
    <div style={{ position: "absolute", inset: 0, padding: pad, background: "#0d1015", fontFamily: C.mono, fontSize,
      lineHeight, color: "#d5dae1", whiteSpace: "pre-wrap", wordBreak: "break-all",
      display: "flex", flexDirection: "column", justifyContent: top ? "flex-start" : "flex-end" }}>
      {shown.map((l, i) => (
        <div key={i} style={{ color: l.color, fontWeight: l.bold ? 700 : 400, background: l.bg, borderRadius: 4 }}>
          <AnsiLine text={l.text} />
        </div>
      ))}
    </div>
  );
};

/** Typed shell command: returns visible prompt+command for frame f (typing starts at `start`). */
export const typed = (cmd: string, f: number, start: number, cps = 45, fps = 30) => {
  const n = Math.max(0, Math.floor(((f - start) / fps) * cps));
  return cmd.slice(0, n) + (n < cmd.length && f >= start && Math.floor(f / 8) % 2 === 0 ? "▌" : "");
};

/** Narration caption bar. */
export const Caption: React.FC<{ text: string; from: number; to: number }> = ({ text, from, to }) => {
  const f = useCurrentFrame();
  if (f < from || f > to) return null;
  const o = Math.min(fadeIn(f, from, 8), interpolate(f, [to - 8, to], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }));
  return (
    <div style={{ position: "absolute", left: 0, right: 0, bottom: 34, display: "flex", justifyContent: "center", opacity: o }}>
      <div style={{ maxWidth: 1500, padding: "14px 28px", borderRadius: 12, background: "rgba(8,10,14,.82)",
        border: "1px solid #2a313b", color: "#f3f5f8", fontFamily: C.sans, fontSize: 34, lineHeight: 1.35,
        textAlign: "center", fontWeight: 500 }}>{text}</div>
    </div>
  );
};

/** Spring-in label with an arrow/box highlight. */
export const Callout: React.FC<{ x: number; y: number; w: number; h: number; label: string; at: number; color?: string; labelPos?: "top" | "bottom" }> = ({
  x, y, w, h, label, at, color = C.bad, labelPos = "top",
}) => {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  if (f < at) return null;
  const s = spring({ frame: f - at, fps, config: { damping: 14 } });
  return (
    <>
      <div style={{ position: "absolute", left: x, top: y, width: w, height: h, borderRadius: 10,
        border: `4px solid ${color}`, opacity: s, transform: `scale(${1.08 - 0.08 * s})`,
        boxShadow: `0 0 30px ${color}66` }} />
      <div style={{ position: "absolute", left: x, top: labelPos === "top" ? y - 54 : y + h + 10, opacity: s,
        background: color, color: "#fff", fontFamily: C.sans, fontWeight: 700, fontSize: 24, padding: "6px 14px",
        borderRadius: 8 }}>{label}</div>
    </>
  );
};

export const SceneTag: React.FC<{ n: string; text: string }> = ({ n, text }) => {
  const f = useCurrentFrame();
  return (
    <div style={{ position: "absolute", left: 60, top: 34, display: "flex", alignItems: "center", gap: 14,
      fontFamily: C.sans, opacity: fadeIn(f, 0, 10) }}>
      <div style={{ background: C.accent, color: "#0b0e12", fontWeight: 800, fontSize: 20, borderRadius: 6, padding: "3px 10px" }}>{n}</div>
      <div style={{ color: C.fg, fontSize: 26, fontWeight: 600 }}>{text}</div>
    </div>
  );
};
