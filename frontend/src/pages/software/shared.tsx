// Small pieces shared by the Software Catalog and Mapping Review screens.
import { Pill } from "../../components/ui";
import type { Key } from "../../i18n";
import { useT } from "../../lib/i18n";

export const UNRESOLVED = ["needs_review", "unmapped", "pending"];

const TONE: Record<string, string> = {
  auto: "ok", approved: "ok", needs_review: "warn", unmapped: "purple", pending: "grey", rejected: "bad", ignored: "grey",
};

/** Mapping state + confidence, e.g. "Auto · 0.95", "Review · 0.62", "Unmapped". */
export function ConfPill({ status, confidence, sm = true }: { status: string; confidence?: number | null; sm?: boolean }) {
  const t = useT();
  const label = t(`sw.status.${TONE[status] ? status : "pending"}` as Key);
  const showConf = confidence !== null && confidence !== undefined && (status === "auto" || status === "needs_review");
  return <Pill tone={TONE[status] || "grey"} sm={sm}>{label}{showConf ? ` · ${confidence.toFixed(2)}` : ""}</Pill>;
}

export function cpe23(cpe: string | null | undefined, version = "*", update = "*"): string | null {
  if (!cpe) return null;
  if (cpe.startsWith("cpe:2.3:")) return cpe;
  return `cpe:2.3:${cpe}:${version || "*"}:${update || "*"}:*:*:*:*:*:*`;
}

export const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
