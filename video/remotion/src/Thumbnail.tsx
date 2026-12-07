import React from "react";
import { AbsoluteFill, Img, staticFile } from "remotion";
import { ev, stateAt } from "./data";
import { C } from "./components";

/** YouTube thumbnail (1280x720): real red dashboard frame from the captured run + title. */
export const Thumbnail: React.FC = () => {
  const s = stateAt(ev("detected") + 6);
  // Source screenshot is 2160px wide; show status, batches and findings.
  const crop = { x: 40, y: 120, w: 1180 }, w = 760, k = w / crop.w;
  return (
    <AbsoluteFill style={{ background: `radial-gradient(900px 600px at 80% 30%, #3a1214 0%, ${C.bg} 65%)`, fontFamily: C.sans }}>
      <div style={{ position: "absolute", right: -110, top: 70, width: w, height: 600, borderRadius: 18, overflow: "hidden",
        border: `3px solid ${C.bad}`, boxShadow: `0 0 60px ${C.bad}88`, transform: "rotate(-3deg)" }}>
        <Img src={staticFile(s.png)} style={{ position: "absolute", left: -crop.x * k, top: -crop.y * k, width: 2160 * k }} />
      </div>
      <div style={{ position: "absolute", left: 56, top: 70, width: 600 }}>
        <div style={{ fontSize: 118, fontWeight: 900, letterSpacing: -4, color: C.fg, lineHeight: 1 }}>
          Log<span style={{ color: C.ok }}>Seal</span></div>
        <div style={{ marginTop: 26, fontSize: 68, fontWeight: 900, lineHeight: 1.02, color: "#fff", letterSpacing: -2 }}>
          Caught<br /><span style={{ color: C.bad }}>log tampering</span></div>
        <div style={{ marginTop: 30, display: "inline-block", background: C.bad, color: "#fff", fontWeight: 800, fontSize: 27,
          padding: "10px 20px", borderRadius: 10 }}>✗ deleted &amp; edited lines found</div>
        <div style={{ marginTop: 40, fontSize: 23, color: "#c4cad3", fontWeight: 600 }}>
          Anchored with the Compellio Registry API</div>
      </div>
    </AbsoluteFill>
  );
};
