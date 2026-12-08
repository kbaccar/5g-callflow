#!/usr/bin/env node
// Inlines src/ into a single self-contained dist/index.html and copies the sample captures.
"use strict";
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const src = (f) => fs.readFileSync(path.join(root, "src", f), "utf8");
const out = path.join(root, "dist");

let html = src("page.html");
const inline = (marker, file) => {
  if (!html.includes(marker)) throw new Error(`marker ${marker} missing from page.html`);
  html = html.replace(marker, () => src(file).replace(/<\/script/gi, "<\\/script"));
};
inline("/*CSS*/", "style.css");
inline("/*CORE*/", "core.js");
inline("/*FLOWS*/", "flows.js");
inline("/*EXT*/", "ext.js");
inline("/*APP*/", "app.js");

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, "captures"), { recursive: true });
fs.writeFileSync(path.join(out, "index.html"), html);
fs.writeFileSync(path.join(out, ".nojekyll"), "");
for (const f of fs.readdirSync(path.join(root, "captures"))) {
  fs.copyFileSync(path.join(root, "captures", f), path.join(out, "captures", f));
}
fs.copyFileSync(path.join(root, "assets", "og-image.png"), path.join(out, "og-image.png"));
console.log(`dist/index.html  ${(html.length / 1024).toFixed(1)} KB`);
