// Validates internal links in repository Markdown: relative file links must resolve to an existing
// file or directory, and `#anchor` fragments must match a heading in the target (GitHub slug rules).
// External (http/https/mailto) links are NOT fetched: this check is offline and deterministic.
//   node scripts/check-markdown-links.mjs
// Documented exceptions (for example a link inside a frozen, byte-pinned file whose target stayed
// in the private archive) are listed in .markdown-link-exceptions.json at the repository root as
// [{ "file": "<path>", "target": "<link target>", "reason": "<why>" }]; every entry must still match.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "out",
  "dist",
  "target",
  "test-results",
  ".cache",
  ".venv",
]);

const files = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (name.endsWith(".md")) files.push(path);
  }
};
walk(root);

const slug = (heading) =>
  heading
    .trim()
    .toLowerCase()
    .replace(/<[^>]+>/g, "")
    .replace(/[`*_~]/g, "")
    .replace(/[^\p{L}\p{N}\s-]/gu, "")
    .replace(/\s/g, "-");

const anchorCache = new Map();
const anchorsOf = (file) => {
  if (!anchorCache.has(file)) {
    const seen = new Map();
    const set = new Set();
    let fenced = false;
    for (const line of readFileSync(file, "utf8").split("\n")) {
      if (/^\s*```/.test(line)) fenced = !fenced;
      const match = !fenced && /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
      if (!match) continue;
      const base = slug(match[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      set.add(n === 0 ? base : `${base}-${n}`);
    }
    anchorCache.set(file, set);
  }
  return anchorCache.get(file);
};

const exceptionsFile = join(root, ".markdown-link-exceptions.json");
const exceptions = existsSync(exceptionsFile)
  ? JSON.parse(readFileSync(exceptionsFile, "utf8"))
  : [];
for (const e of exceptions)
  if (!e.file || !e.target || !e.reason)
    throw new Error(`Incomplete link exception: ${JSON.stringify(e)}`);
const usedExceptions = new Set();
const excepted = (file, target) => {
  const i = exceptions.findIndex(
    (e) => e.file === relative(root, file) && e.target === target,
  );
  if (i >= 0) usedExceptions.add(i);
  return i >= 0;
};

const problems = [];
let checked = 0;
for (const file of files) {
  let fenced = false;
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, index) => {
    if (/^\s*```/.test(line)) fenced = !fenced;
    if (fenced) return;
    const withoutCode = line.replace(/`[^`]*`/g, "");
    for (const m of withoutCode.matchAll(
      /!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g,
    )) {
      const target = m[1];
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) continue; // external
      const [rawPath, fragment] = target.split("#");
      const path = decodeURIComponent(rawPath);
      const absolute = path === "" ? file : resolve(dirname(file), path);
      checked++;
      const where = `${relative(root, file)}:${index + 1}`;
      if (excepted(file, target)) continue;
      if (!existsSync(absolute)) {
        problems.push(`${where}: missing target ${target}`);
        continue;
      }
      if (fragment && absolute.endsWith(".md") && statSync(absolute).isFile()) {
        if (
          !anchorsOf(absolute).has(decodeURIComponent(fragment).toLowerCase())
        )
          problems.push(
            `${where}: no heading for #${fragment} in ${relative(root, absolute)}`,
          );
      }
    }
  });
}
exceptions.forEach((e, i) => {
  if (!usedExceptions.has(i))
    problems.push(
      `stale link exception (no longer present): ${e.file} -> ${e.target}`,
    );
});
if (problems.length) {
  console.error(problems.join("\n"));
  console.error(
    `\n${problems.length} broken internal link(s) in ${files.length} Markdown files`,
  );
  process.exit(1);
}
console.log(
  `check-markdown-links: ${checked} internal links in ${files.length} Markdown files, 0 broken, ${exceptions.length} documented exception(s)`,
);
