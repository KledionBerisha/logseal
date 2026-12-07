# LogSeal demo video (Remotion)

The 1:51 demo video is built from a **real run** of the Docker Compose demo, not from mock data:

1. `video/capture/capture.py` runs the stack, the attacker (`intrude`, `cover`) and the verifier, and saves
   every `/api/report` response (once a second), the agent log and all command output in `video/capture/out/`.
2. `tools/build_data.py` serves the real `logseal/static/dashboard.html` with each captured report,
   screenshots it in headless Chrome, and writes `public/data.json`.
3. Remotion (`src/`) lays out those screenshots and the real terminal output with titles and captions.

```bash
cd video/remotion
npm install
npm run data        # screenshots + data.json from ../capture/out (needs Google Chrome)
npm run studio      # preview
npm run render      # -> out/LogSeal_demo.mp4
npx remotion still src/index.ts Thumbnail out/LogSeal_thumbnail.png --image-format=png   # YouTube thumbnail
```

To record a fresh run first: `python3 video/capture/capture.py` from the repo root (resets the stack's volumes).
Zoom and callout positions for the findings close-up are in `public/tune.json`.
