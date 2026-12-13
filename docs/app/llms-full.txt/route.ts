import { i18n } from "@/lib/i18n";
import { getDocsLlms } from "@/lib/llms";

export const revalidate = false;

export async function GET() {
  return new Response(await (await getDocsLlms()).full(i18n.defaultLanguage));
}
