// Records demo-video.html to webm, then converts to LinkedIn-ready MP4.
import { chromium } from "playwright";
import { execFileSync } from "node:child_process";
import { renameSync, mkdirSync, statSync } from "node:fs";
import ffmpeg from "ffmpeg-static";

const OUT = "C:/Users/amerr/groundcontrol/demo"; // repo folder name on disk (brand is Ephor)
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch({ args: ["--allow-file-access-from-files"] });
const ctx = await browser.newContext({
  viewport: { width: 1920, height: 1080 },
  colorScheme: "dark",
  recordVideo: { dir: ".", size: { width: 1920, height: 1080 } },
});
const page = await ctx.newPage();
await page.goto("file:///C:/Users/amerr/groundcontrol/demo/demo-video.html");
await page.waitForTimeout(88000);
const video = page.video();
await ctx.close();
const webm = await video.path();
await browser.close();
renameSync(webm, OUT + "/ephor-demo.webm");
console.log("webm done");

execFileSync(ffmpeg, [
  "-y", "-i", OUT + "/ephor-demo.webm",
  "-c:v", "libx264", "-preset", "slow", "-crf", "20",
  "-pix_fmt", "yuv420p", "-r", "30", "-movflags", "+faststart",
  OUT + "/ephor-demo.mp4",
], { stdio: "ignore" });
const mb = (statSync(OUT + "/ephor-demo.mp4").size / 1e6).toFixed(1);
console.log(`mp4 done — ${mb} MB → ${OUT}/ephor-demo.mp4`);
