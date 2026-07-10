// Records demo-video.html to webm, then converts to LinkedIn-ready MP4.
import { chromium } from "playwright";
import { execFileSync } from "node:child_process";
import { renameSync, mkdirSync, statSync } from "node:fs";
import ffmpeg from "ffmpeg-static";

const OUT = "C:/Users/amerr/groundcontrol/demo";
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch({ args: ["--allow-file-access-from-files"] });
const ctx = await browser.newContext({
  viewport: { width: 1920, height: 1080 },
  colorScheme: "dark",
  recordVideo: { dir: ".", size: { width: 1920, height: 1080 } },
});
const page = await ctx.newPage();
await page.goto("file:///C:/Users/amerr/groundcontrol/demo/demo-video.html");
await page.waitForTimeout(64000);
const video = page.video();
await ctx.close();
const webm = await video.path();
await browser.close();
renameSync(webm, OUT + "/groundcontrol-demo.webm");
console.log("webm done");

execFileSync(ffmpeg, [
  "-y", "-i", OUT + "/groundcontrol-demo.webm",
  "-c:v", "libx264", "-preset", "slow", "-crf", "20",
  "-pix_fmt", "yuv420p", "-r", "30", "-movflags", "+faststart",
  OUT + "/groundcontrol-demo.mp4",
], { stdio: "ignore" });
const mb = (statSync(OUT + "/groundcontrol-demo.mp4").size / 1e6).toFixed(1);
console.log(`mp4 done — ${mb} MB → ${OUT}/groundcontrol-demo.mp4`);
