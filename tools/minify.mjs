// Minify every inline <script> of an HTML page read from stdin (used for the entry stub, whose
// size decides how long the itty.bitty / fragment links are).
import { minify } from "../build/minify/node_modules/terser/main.js";
let html = "";
for await (const c of process.stdin) html += c;
const parts = [];
let last = 0;
for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
  const r = await minify(m[1], { ecma: 2020, compress: { passes: 2 }, mangle: true, format: { quote_keys: true, ascii_only: false } });
  parts.push(html.slice(last, m.index), "<script>", r.code, "</script>");
  last = m.index + m[0].length;
}
parts.push(html.slice(last));
process.stdout.write(parts.join("").split("\n").map((l) => l.trim()).filter(Boolean).join("\n"));
