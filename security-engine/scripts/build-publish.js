"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execSync } = require("node:child_process");
const { build } = require("esbuild");

const rootDir = path.resolve(__dirname, "..");
const distEntry = path.join(rootDir, "dist", "index.js");
const publishDir = path.join(rootDir, "publish");
const publishEntry = path.join(publishDir, "index.js");

function ensureCleanPublishDir() {
  if (fs.existsSync(publishDir)) {
    fs.rmSync(publishDir, { recursive: true, force: true });
  }

  fs.mkdirSync(publishDir, { recursive: true });
}

function runBuild() {
  execSync("npm run build", {
    cwd: rootDir,
    stdio: "inherit",
  });
}

async function bundleAndMinify() {
  await build({
    entryPoints: [distEntry],
    outfile: publishEntry,
    bundle: true,
    minify: true,
    platform: "node",
    format: "cjs",
    target: ["node18"],
    logLevel: "silent",
  });
}

async function main() {
  runBuild();
  ensureCleanPublishDir();
  await bundleAndMinify();
  console.log("publish bundle generated at security-engine/publish/index.js");
}

main().catch((error) => {
  console.error("Failed to build publish artifact", error);
  process.exit(1);
});
