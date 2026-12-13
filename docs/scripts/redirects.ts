import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { docsRoute, site } from "../lib/shared";
import locales from "../lib/locales.json";
import anchors from "./legacy-anchors.json";

const redirects = new Map<string, string>();
const sitemap = await readFile("out/sitemap.xml", "utf8");
const pages = new Set(
  Array.from(
    sitemap.matchAll(/<loc>([^<]+)<\/loc>/g),
    ([, url]) => new URL(url).pathname,
  ),
);

function resolve(lang: string, slug: string) {
  const url = lang + docsRoute + "/" + slug;
  return pages.has("/" + url) ? url : "en" + docsRoute + "/" + slug;
}

const prefix = "/en" + docsRoute + "/";
for (const page of pages) {
  if (!page.startsWith(prefix)) continue;
  const slug = page.slice(prefix.length);
  if (slug) redirects.set(slug, resolve("en", slug));
  redirects.set("zh/" + slug, resolve("zh-Hans", slug));
}

for (const [alias, client] of Object.entries({
  sfa: "android",
  sfi: "apple",
  sfm: "apple",
  sft: "apple",
  sfl: "desktop",
})) {
  const slug = `clients/${client}/`;
  redirects.set(`installation/clients/${alias}/`, resolve("en", slug));
  redirects.set(`zh/installation/clients/${alias}/`, resolve("zh-Hans", slug));
}

for (const lang of locales) {
  for (const slug of ["changelog/", "configuration/"]) {
    const path = lang + docsRoute + "/" + slug;
    const to = resolve(lang, slug);
    if (to !== path) redirects.set(path, to);
  }
}

for (const [from, to] of redirects) {
  const target = "/" + to;
  const aliases = anchors[("/" + from) as keyof typeof anchors];
  for (const alias of Object.values(aliases ?? {})) {
    if (alias.startsWith("/") && !pages.has(alias)) {
      throw new Error(`Missing redirect destination ${alias}`);
    }
  }
  const rewrite = aliases
    ? `const aliases = ${JSON.stringify(aliases)};
try {
  const key = decodeURIComponent(hash.slice(1));
  if (Object.hasOwn(aliases, key)) {
    const alias = aliases[key];
    if (alias.startsWith("/")) {
      target = alias;
      hash = "";
    } else {
      hash = "#" + alias;
    }
  }
} catch {}`
    : "";
  if (!pages.has(target) || !existsSync(join("out", to, "index.html"))) {
    throw new Error(`Missing redirect destination ${target}`);
  }
  await mkdir(join("out", from), { recursive: true });
  await writeFile(
    join("out", from, "index.html"),
    `<!doctype html>
<meta charset="utf-8">
<title>sing-box</title>
<link rel="canonical" href="${site}${target}">
<script>
let target = ${JSON.stringify(target)};
let hash = location.hash;
${rewrite}
location.replace(target + location.search + hash);
</script>
<noscript><meta http-equiv="refresh" content="0;url=${target}"></noscript>
<a href="${target}">sing-box</a>
`,
  );
}
