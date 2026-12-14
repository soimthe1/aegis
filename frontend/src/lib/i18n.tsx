import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ar, en, type Key } from "../i18n";

export type Lang = "en" | "ar";
const STORE = "pgvm.lang";
let current: Lang = (() => {
  try {
    return (localStorage.getItem(STORE) as Lang) === "ar" ? "ar" : "en";
  } catch {
    return "en";
  }
})();

export const getLang = () => current;

function apply(lang: Lang) {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
}
apply(current);

export function translate(lang: Lang, key: Key, vars?: Record<string, string | number>): string {
  let s: string = (lang === "ar" ? ar : en)[key] ?? (en as Record<string, string>)[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v));
  return s;
}

type Ctx = { lang: Lang; dir: "ltr" | "rtl"; t: (key: Key, vars?: Record<string, string | number>) => string; toggle: () => void };
const I18n = createContext<Ctx | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLang] = useState<Lang>(current);
  useEffect(() => {
    current = lang;
    apply(lang);
    try {
      localStorage.setItem(STORE, lang);
    } catch { /* storage unavailable: keep in memory */ }
  }, [lang]);
  const t = useCallback((key: Key, vars?: Record<string, string | number>) => translate(lang, key, vars), [lang]);
  const value = useMemo<Ctx>(() => ({ lang, dir: lang === "ar" ? "rtl" : "ltr", t,
    toggle: () => setLang((l) => (l === "ar" ? "en" : "ar")) }), [lang, t]);
  return <I18n.Provider value={value}>{children}</I18n.Provider>;
}

export function useI18n(): Ctx {
  const c = useContext(I18n);
  if (!c) throw new Error("useI18n outside provider");
  return c;
}

export const useT = () => useI18n().t;
