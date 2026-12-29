import { spawn, type ChildProcess } from "node:child_process";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";

// Keep non-delivering fixture values out of the release artifact.
await mkdir(".tmp", { recursive: true });
const fixture = await mkdtemp(resolve(".tmp/integrations."));
const env = {
  ...process.env,
  ASTRO_OUTPUT_DIR: join(fixture, "dist"),
  PUBLIC_ENABLE_CONSENT: "true",
  RUN_INTEGRATION_TESTS: "true",
  PUBLIC_GA_MEASUREMENT_ID: "G-TEST12345",
};

let child: ChildProcess | undefined;
let interrupted: NodeJS.Signals | undefined;
const interrupt = (signal: NodeJS.Signals) => {
  interrupted = signal;
  child?.kill(signal);
};
const onInterrupt = () => interrupt("SIGINT");
const onTerminate = () => interrupt("SIGTERM");
process.on("SIGINT", onInterrupt);
process.on("SIGTERM", onTerminate);

async function run(args: string[]): Promise<number> {
  return new Promise((resolveStatus, reject) => {
    child = spawn("npm", args, { env, stdio: "inherit" });
    child.once("error", reject);
    child.once("close", (status) => {
      child = undefined;
      resolveStatus(status ?? 1);
    });
  });
}

try {
  for (const args of [
    ["run", "build"],
    ["run", "test:artifacts"],
    ["run", "test:browser", "--", "integrations"],
  ]) {
    if (interrupted) break;
    const status = await run(args);
    if (status !== 0) {
      process.exitCode = status;
      break;
    }
  }
} finally {
  process.off("SIGINT", onInterrupt);
  process.off("SIGTERM", onTerminate);
  await rm(fixture, { recursive: true, force: true });
}
if (interrupted) process.exitCode = interrupted === "SIGINT" ? 130 : 143;
