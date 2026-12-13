import { i18n } from "@/lib/i18n";
import { docsRoute } from "@/lib/shared";

const redirect = `
const supported = ${JSON.stringify(i18n.languages)};
function match(tag) {
  try {
    const locale = new Intl.Locale(tag);
    const { language, script, region } = locale.maximize();
    if (language === "yue") return script === "Hans" ? "zh-Hans" : "zh-HK";
    if (language === "zh") return script === "Hans" ? "zh-Hans" : ["HK", "MO"].includes(region) ? "zh-HK" : "zh-Hant";
    if (language === "pt") return region === "BR" ? "pt-BR" : "pt-PT";
    if (language === "es") return ["419","AR","BO","BR","BZ","CL","CO","CR","CU","DO","EC","GT","HN","MX","NI","PA","PE","PR","PY","SV","US","UY","VE"].includes(region) ? "es-419" : "es";
    if (language === "fr") return region === "CA" ? "fr-CA" : "fr";
    if (language === "no" || language === "nn") return "nb";
    if (supported.includes(language) && script === new Intl.Locale(language).maximize().script) return language;
  } catch { return undefined; }
}
const preferred = ["#home", "#license"].includes(location.hash) ? "en" : (navigator.languages ?? [navigator.language]).map(match).find(Boolean);
location.replace("/" + (preferred ?? ${JSON.stringify(i18n.defaultLanguage)}) + ${JSON.stringify(docsRoute)} + "/" + location.search + location.hash);
`;

export default function RootPage() {
  return (
    <>
      <script dangerouslySetInnerHTML={{ __html: redirect }} />
      <noscript>
        <meta
          httpEquiv="refresh"
          content={`0;url=/${i18n.defaultLanguage}${docsRoute}/`}
        />
      </noscript>
    </>
  );
}
