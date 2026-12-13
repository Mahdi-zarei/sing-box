import { use } from "react";
import {
  createGetUrl,
  loader,
  PathUtils,
  type MetaData,
  type StaticSource,
  type VirtualFile,
} from "fumadocs-core/source";
import type * as PageTree from "fumadocs-core/page-tree";
import type { I18nProviderProps } from "fumadocs-ui/contexts/i18n";
import type { LayoutTab } from "fumadocs-ui/layouts/shared";
import type { MDXContent } from "mdx/types";
import type { TOCItemType } from "fumadocs-core/toc";
import type { StructuredData } from "fumadocs-core/mdx-plugins";
import { i18n } from "./i18n";
import { docsRoute } from "./shared";
import navigation from "./navigation.json";
import type { Label } from "./labels";
import meta from "@/.source/locales/meta.json";
import { localeModules } from "@/.source/locales";

export interface DocPageData {
  title: string;
  description?: string;
  full?: boolean;
  load: () => Promise<{
    body: MDXContent;
    toc: TOCItemType[];
  }>;
  structuredData: () => Promise<StructuredData>;
  getText: (type: "raw" | "processed") => Promise<string>;
}

type LocaleVirtualFile = VirtualFile<{
  pageData: DocPageData;
  metaData: MetaData;
}>;

const getUrl = createGetUrl(docsRoute, i18n);
const languagesWithArticles = new Set(meta.articles);
const languagesWithHome = new Set(meta.hasHome);
const availability = new Map<
  string,
  { has?: Set<string>; missing?: Set<string> }
>(
  Object.entries(
    meta.availability as Record<string, { has?: string[]; missing?: string[] }>,
  ).map(([lang, entry]) => [
    lang,
    {
      has: entry.has ? new Set(entry.has) : undefined,
      missing: entry.missing ? new Set(entry.missing) : undefined,
    },
  ]),
);

export function hasLocale(locale: string) {
  return Object.hasOwn(localeModules, locale);
}

export function hasTranslation(slugs: string[], locale: string) {
  if (!slugs.length || locale === i18n.defaultLanguage) return true;
  const entry = availability.get(locale);
  if (!entry) return false;
  const key = slugs.join("/");
  if (entry.has) return entry.has.has(key);
  if (entry.missing) return !entry.missing.has(key);
  return false;
}

export function pageUrl(slugs: string[], locale = i18n.defaultLanguage) {
  return getUrl(
    slugs,
    hasTranslation(slugs, locale) ? locale : i18n.defaultLanguage,
  );
}

export function hasArticles(locale: string) {
  return languagesWithArticles.has(locale);
}

type NavEntry = {
  title?: string;
  root?: boolean;
  pages: string[];
};

function firstPageUrl(nodes: PageTree.Node[]): string | undefined {
  for (const node of nodes) {
    if (node.type === "page") return node.url;
    if (node.type === "folder") {
      if (node.index) return node.index.url;
      const nested = firstPageUrl(node.children);
      if (nested) return nested;
    }
  }
}

export function getSectionTabs(tree: PageTree.Root): LayoutTab[] {
  const tabs: LayoutTab[] = [];
  for (const node of tree.children) {
    if (node.type !== "folder" || !node.root) continue;
    const url = node.index?.url ?? firstPageUrl(node.children);
    if (!url) continue;
    tabs.push({
      title: node.name,
      icon: node.icon,
      description: node.description,
      url,
      $folder: node,
    });
  }
  return tabs;
}

function createLocaleLoader(
  lang: string,
  files: LocaleVirtualFile[],
  labels: Record<string, string>,
) {
  const navMeta: LocaleVirtualFile[] = Object.entries(
    navigation as Record<string, NavEntry>,
  ).map(([folder, item]) => ({
    type: "meta" as const,
    path: PathUtils.joinPath(folder, `meta.${lang}.json`),
    data: {
      pages: item.pages,
      root: item.root,
      title: item.title ? (labels[item.title] ?? item.title) : "sing-box",
    },
  }));
  const sourceInput: StaticSource<{
    pageData: DocPageData;
    metaData: MetaData;
  }> = {
    files: [...files, ...navMeta],
  };
  return loader({
    baseUrl: docsRoute,
    url: pageUrl,
    i18n: {
      defaultLanguage: i18n.defaultLanguage,
      languages:
        lang === i18n.defaultLanguage
          ? [i18n.defaultLanguage]
          : [i18n.defaultLanguage, lang],
    },
    source: sourceInput,
    pageTree: {
      transformers: [
        {
          root(node) {
            const homeChildren: PageTree.Node[] = [];
            const sections: PageTree.Node[] = [];
            for (const child of node.children) {
              if (child.type === "folder" && child.root) {
                sections.push(child);
              } else {
                homeChildren.push(child);
              }
            }
            if (homeChildren.length > 0) {
              const homeFolder: PageTree.Folder = {
                type: "folder",
                $id: `${this.locale ?? lang}:home`,
                name: labels.Home ?? "Home",
                root: true,
                children: homeChildren,
              };
              node.children = [homeFolder, ...sections];
            }
            return node;
          },
        },
      ],
    },
  });
}

export interface LocaleBundle {
  source: ReturnType<typeof createLocaleLoader>;
  label: (key: Label) => string;
  i18n: (slug: string[]) => I18nProviderProps;
}

type TrackedPromise<T> = Promise<T> & {
  status: "pending" | "fulfilled" | "rejected";
  value?: T;
  reason?: unknown;
};

function track<T>(promise: Promise<T>): TrackedPromise<T> {
  const tracked = promise as TrackedPromise<T>;
  tracked.status = "pending";
  promise.then(
    (value) => {
      tracked.status = "fulfilled";
      tracked.value = value;
    },
    (reason) => {
      tracked.status = "rejected";
      tracked.reason = reason;
    },
  );
  return tracked;
}

const bundleCache = new Map<string, TrackedPromise<LocaleBundle>>();

async function buildLocaleBundle(lang: string): Promise<LocaleBundle> {
  const loadMod = localeModules[lang];
  if (!loadMod) throw new Error(`Unknown locale: ${lang}`);
  const mod = await loadMod();
  const files: LocaleVirtualFile[] = [];

  for (const item of mod.fallbackPages) {
    files.push({
      type: "page" as const,
      path: item.path,
      data: {
        title: mod.labels[item.title] ?? item.title,
        load: () => {
          throw new Error(`Fallback page cannot be loaded: ${item.path}`);
        },
        structuredData: () => {
          throw new Error(`Fallback page has no structuredData: ${item.path}`);
        },
        getText: () => {
          throw new Error(`Fallback page has no text: ${item.path}`);
        },
      },
    });
  }

  if (mod.docs) {
    files.push(...(mod.docs.toFumadocsSource().files as LocaleVirtualFile[]));
  }

  if (lang !== i18n.defaultLanguage && !languagesWithHome.has(lang)) {
    const enMod = await localeModules[i18n.defaultLanguage]();
    const enFiles = (enMod.docs?.toFumadocsSource().files ??
      []) as LocaleVirtualFile[];
    const home = enFiles.find((file) => file.path === "index.mdx");
    if (!home || home.type !== "page") {
      throw new Error("Missing documentation home page");
    }
    files.push({
      ...home,
      path: `index.${lang}.mdx`,
      data: { ...home.data, title: mod.labels.Home ?? "Home" },
    });
  }

  const source = createLocaleLoader(lang, files, mod.labels);
  return {
    source,
    label: (key: Label) => mod.labels[key] ?? key,
    i18n: (slug: string[]): I18nProviderProps => ({
      locale: lang,
      defaultLanguage: i18n.defaultLanguage,
      translations: mod.ui,
      locales: meta.locales.filter(({ locale }) =>
        hasTranslation(slug, locale),
      ),
    }),
  };
}

export function loadLocaleSource(lang: string): TrackedPromise<LocaleBundle> {
  let promise = bundleCache.get(lang);
  if (!promise) {
    promise = track(
      buildLocaleBundle(lang).catch((error) => {
        if (bundleCache.get(lang) === promise) bundleCache.delete(lang);
        throw error;
      }),
    );
    bundleCache.set(lang, promise);
  }
  return promise;
}

export function readLocaleSource(lang: string): LocaleBundle {
  const promise = loadLocaleSource(lang);
  return promise.status === "fulfilled"
    ? promise.value!
    : use(promise as Promise<LocaleBundle>);
}
