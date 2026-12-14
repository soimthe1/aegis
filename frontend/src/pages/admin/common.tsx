// Small helpers shared by the administration sections.
import { useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Icon } from "../../components/Icon";
import { CopyText, Modal, Pill } from "../../components/ui";
import type { Key } from "../../i18n";
import { useT } from "../../lib/i18n";

export function useInval() {
  const qc = useQueryClient();
  return (...keys: string[]) => keys.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
}

const TONE: Record<string, string> = {
  ok: "ok", active: "ok", succeeded: "ok", completed: "ok", success: "ok", healthy: "ok",
  degraded: "warn", partial: "warn", running: "info", queued: "grey", retired: "grey", disabled: "grey", cancelled: "grey", never: "grey",
  failed: "bad", down: "bad", error: "bad", revoked: "bad",
};

/** Status pill translated through adm.st.* when known, raw value otherwise. */
export function St({ s }: { s: string | null | undefined }) {
  const t = useT();
  if (!s) return <span className="muted">—</span>;
  const k = `adm.st.${s}` as Key;
  const label = t(k);
  return <Pill tone={TONE[s] || "grey"} sm>{label === k ? s : label}</Pill>;
}

export function YesNo({ v }: { v: boolean | null | undefined }) {
  const t = useT();
  if (v === null || v === undefined) return <span className="muted">—</span>;
  return v ? <span className="row" style={{ gap: 5, display: "inline-flex" }}><i className="dot ok" />{t("common.yes")}</span>
    : <span className="row" style={{ gap: 5, display: "inline-flex" }}><i className="dot down" />{t("common.no")}</span>;
}

/** A shown-once secret (service token). */
export function TokenModal({ name, token, onClose }: { name: string; token: string; onClose: () => void }) {
  const t = useT();
  return (
    <Modal title={t("adm.sa.token_title", { name })} icon="key" onClose={onClose}
      footer={<button className="btn primary" onClick={onClose}>{t("adm.sa.token_stored")}</button>}>
      <div className="col">
        <div className="callout warn"><Icon name="alert" /><div><b>{t("adm.sa.token_once")}</b> {t("adm.sa.token_once_detail")}</div></div>
        <div className="adm-token"><CopyText value={token} /></div>
      </div>
    </Modal>
  );
}

export function Section({ id, children }: { id: string; children: ReactNode }) {
  return <div id={`adm-${id}`} className="adm-anchor">{children}</div>;
}

export function JsonView({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <span className="muted">—</span>;
  return <pre className="code adm-json">{JSON.stringify(value, null, 2)}</pre>;
}
