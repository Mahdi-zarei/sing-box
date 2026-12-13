"use client";

import { slug as headingId } from "github-slugger";
import { notFound } from "next/navigation";
import { use } from "react";
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from "fumadocs-ui/layouts/notebook/page";
import Link from "fumadocs-core/link";
import { Home } from "@/components/home";
import { getMDXComponents } from "@/components/mdx";
import { site } from "@/lib/shared";
import {
  hasLocale,
  hasTranslation,
  pageUrl,
  readLocaleSource,
} from "@/lib/source";

export function Article({ lang, slug }: { lang: string; slug: string[] }) {
  if (!hasLocale(lang)) notFound();
  const { source, label } = readLocaleSource(lang);
  const page = source.getPage(slug, lang);
  if (!page || !hasTranslation(page.slugs, lang)) notFound();

  const { body: MDX, toc } = use(page.data.load());
  const home = page.slugs.length === 0;
  const titleId = headingId(page.data.title);
  const content = (
    <MDX
      components={getMDXComponents(label, {
        ...(home && {
          h2: () => (
            <h2 id={toc[0]?.url.slice(1) || "license"}>{label("License")}</h2>
          ),
        }),
        a: ({ href, ...props }) => {
          let url = href && source.resolveHref(href, page);
          if (url?.startsWith(site + "/")) url = url.slice(site.length);
          if (
            url &&
            /^\/(?:zh\/)?(?:$|(?:configuration|installation|manual|clients|migration|deprecated|changelog|support|sponsors)(?:[/?#]|$))/.test(
              url,
            ) &&
            !url.startsWith("/installation/tools/")
          ) {
            const { pathname, search, hash } = new URL(url, site);
            const slugs = pathname
              .replace(/^\/zh\//, "/")
              .split("/")
              .filter(Boolean);
            url = pageUrl(slugs, lang) + "/" + search + hash;
          }
          return <Link href={url} {...props} />;
        },
      })}
    />
  );

  return (
    <DocsPage
      toc={toc}
      full={home || page.data.full}
      breadcrumb={{ enabled: !home }}
      footer={{ enabled: !home }}
    >
      {home ? (
        <Home lang={lang} label={label} />
      ) : (
        <>
          <DocsTitle
            id={
              toc.some((item) => item.url === "#" + titleId)
                ? undefined
                : titleId
            }
          >
            {page.data.title}
          </DocsTitle>
          <DocsDescription>{page.data.description}</DocsDescription>
        </>
      )}
      <DocsBody>{content}</DocsBody>
    </DocsPage>
  );
}
