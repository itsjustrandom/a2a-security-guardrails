"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { build } = require("esbuild");

const rootDir = path.resolve(__dirname, "..");
const sourceEntry = path.join(rootDir, "index.js");
const publishDir = path.join(rootDir, "publish");
const publishEntry = path.join(publishDir, "index.js");

function ensureCleanPublishDir() {
  if (fs.existsSync(publishDir)) {
    fs.rmSync(publishDir, { recursive: true, force: true });
  }

  fs.mkdirSync(publishDir, { recursive: true });
}

async function bundleAndMinify() {
  await build({
    entryPoints: [sourceEntry],
    outfile: publishEntry,
    bundle: true,
    minify: true,
    platform: "node",
    format: "cjs",
    target: ["node18"],
    external: ["@a2a-security/node"],
    logLevel: "silent",
  });
}

async function main() {
  ensureCleanPublishDir();
  await bundleAndMinify();
  console.log("publish bundle generated at sdk/a2a-node/publish/index.js");
}

main().catch((error) => {
  console.error("Failed to build A2A adapter publish artifact", error);
  process.exit(1);
});
