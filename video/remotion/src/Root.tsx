import { Composition, Still } from "remotion";
import { Thumbnail } from "./Thumbnail";
import { LogSealDemo, DURATION_S, FPS } from "./Video";

export const Root = () => (
  <>
  <Still id="Thumbnail" component={Thumbnail} width={1280} height={720} />
  <Composition id="LogSealDemo" component={LogSealDemo} durationInFrames={Math.round(DURATION_S * FPS)}
    fps={FPS} width={1920} height={1080} />
  </>
);
