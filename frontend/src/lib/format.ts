// Formatting helpers. Numbers stay in Latin digits in both languages (CVE ids, versions, counts read the
// same everywhere); dates follow the UI language with Latin digits.
import { getLang } from "./i18n";

const locale = () => (getLang() === "ar" ? "ar-u-nu-latn" : "en-GB");

export function num(v: number | null | undefined, digits = 0): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "—";
  return v.toLocaleString("en-US", { maximumFractionDigits: digits, minimumFractionDigits: digits });
}

export function pct(v: number | null | undefined, digits = 1): string {
  if (v === null || v === undefined) return "—";
  return `${(v * 100).toFixed(digits)}%`;
}

export function epss(v: number | null | undefined): string {
  return v === null || v === undefined ? "—" : v.toFixed(3);
}

export function date(v: string | null | undefined): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleDateString(locale(), { year: "numeric", month: "short", day: "2-digit" });
}

export function dateTime(v: string | null | undefined): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString(locale(), { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function ago(v: string | null | undefined): string {
  if (!v) return "—";
  const s = (Date.now() - new Date(v).getTime()) / 1000;
  const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: "auto" });
  if (Math.abs(s) < 60) return rtf.format(-Math.round(s), "second");
  if (Math.abs(s) < 3600) return rtf.format(-Math.round(s / 60), "minute");
  if (Math.abs(s) < 86400) return rtf.format(-Math.round(s / 3600), "hour");
  return rtf.format(-Math.round(s / 86400), "day");
}

/** Left-to-right isolate: keeps "23 h", "4.1 MB" intact inside right-to-left text. */
const ltr = (s: string) => `⁦${s}⁩`;

export function hours(h: number | null | undefined): string {
  if (h === null || h === undefined) return "—";
  if (h < 1) return ltr(`${Math.round(h * 60)} min`);
  if (h < 48) return ltr(`${h.toFixed(h < 10 ? 1 : 0)} h`);
  return ltr(`${Math.round(h / 24)} d`);
}

export function bytes(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  return ltr(`${x.toFixed(i ? 1 : 0)} ${u[i]}`);
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  const total = Math.round(seconds);                  // round once: 599.6 s is 10m 0s, not 9m 60s
  if (total < 60) return ltr(`${total}s`);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return ltr(m < 60 ? `${m}m ${s}s` : `${Math.floor(m / 60)}h ${m % 60}m`);
}

/** Change vs a previous value: {text, dir} where dir 'up' | 'down' | 'flat'. */
export function delta(current: number | null | undefined, previous: number | null | undefined) {
  if (current === null || current === undefined || previous === null || previous === undefined) return null;
  if (previous === 0) return current === 0 ? { text: "0%", dir: "flat" as const } : null;
  const p = ((current - previous) / previous) * 100;
  return { text: `${p > 0 ? "+" : ""}${p.toFixed(0)}%`, dir: p > 0.5 ? "up" as const : p < -0.5 ? "down" as const : "flat" as const };
}

export const initials = (name: string) => name.split(/[\s.]+/).filter(Boolean).slice(0, 2).map((p) => p[0]!.toUpperCase()).join("");
