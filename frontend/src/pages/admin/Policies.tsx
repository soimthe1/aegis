import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Icon } from "../../components/Icon";
import { Band, Card, Confirm, CopyText, DataTable, Field, Kv, Modal, Pill, Q, Switch, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { St, YesNo, useInval } from "./common";

// ------------------------------------------------------------------ alert rules
interface Rule { id: number; name: string; description: string | null; kind: string; condition: Record<string, unknown>; severity: string;
  channels: string[]; enabled: boolean; cooldown_minutes: number; last_fired_at: string | null; updated_at: string | null }
interface Rules { rules: Rule[]; kinds: string[]; channels: { key: string; available: boolean }[] }

function condText(t: ReturnType<typeof useT>, r: Rule) {
  const c = r.condition || {};
  if (r.kind === "epss_threshold") return `EPSS ≥ ${c.epss ?? 0.7}`;
  if (r.kind === "exception_expiring") return t("adm.ar.c_days", { n: String(c.days ?? 14) });
  if (c.band) return t("adm.ar.c_band", { b: t(`sev.${c.band}` as Key) });
  return t(`adm.ar.k.${r.kind}` as Key);
}

export function AlertRulesCard() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["adm-rules"], queryFn: () => api.get<Rules>("/admin/alert-rules") });
  const [edit, setEdit] = useState<Rule | "new" | null>(null);
  const upd = useMutation({ mutationFn: ({ id, body }: { id: number; body: Partial<Rule> }) => api.patch(`/admin/alert-rules/${id}`, body),
    onSuccess: () => inval("adm-rules"), onError: (e) => toast(errorText(e), "error") });
  const manage = can("admin.manage");
  return (
    <Card title={t("adm.ar.title")} subtitle={t("adm.ar.sub")} icon="bell" bodyClass=""
      actions={manage && <button className="btn primary sm" onClick={() => setEdit("new")}>+ {t("adm.ar.new")}</button>}>
      <Q q={q} rows={6}>{(d) => (<>
        <DataTable rows={d.rules} rowKey={(r) => r.id} maxHeight={430} columns={[
          { key: "n", header: t("adm.ar.rule"), render: (r) => <div style={{ minWidth: 170 }}><div className="strong small">{r.name}</div>
            <div className="sub">{r.last_fired_at ? `${t("adm.ar.last_fired")}: ${dateTime(r.last_fired_at)}` : r.description || ""}</div></div> },
          { key: "c", header: t("adm.ar.condition"), render: (r) => <span className={`pill sm ${r.severity === "critical" ? "soft-critical" : r.severity === "high" ? "warn" : "info"}`}>{condText(t, r)}</span> },
          { key: "sev", header: t("common.severity"), render: (r) => <Band value={r.severity} sm /> },
          { key: "ch", header: t("adm.ar.channels"), render: (r) => <span className="small">{r.channels.map((c) => t(`adm.ch.${c}` as Key)).join(", ")}</span> },
          { key: "e", header: t("common.status"), render: (r) => <Switch on={r.enabled} disabled={!manage} onChange={(v) => upd.mutate({ id: r.id, body: { enabled: v } })} label={t("common.enabled")} /> },
          { key: "a", header: "", render: (r) => manage ? <button className="btn sm" onClick={() => setEdit(r)}>{t("common.edit")}</button> : null },
        ]} />
        <div className="tiny muted" style={{ padding: "8px 16px 12px" }}>{t("adm.ar.channels_note", { list: d.channels.filter((c) => !c.available).map((c) => t(`adm.ch.${c.key}` as Key)).join(", ") || "—" })}</div>
        {edit && <RuleModal initial={edit === "new" ? null : edit} meta={d} onClose={() => setEdit(null)} />}
      </>)}</Q>
    </Card>
  );
}

function RuleModal({ initial, meta, onClose }: { initial: Rule | null; meta: Rules; onClose: () => void }) {
  const t = useT();
  const inval = useInval();
  const [f, setF] = useState({ name: initial?.name || "", description: initial?.description || "", kind: initial?.kind || meta.kinds[0],
    severity: initial?.severity || "high", channels: initial?.channels || ["in_app"], cooldown_minutes: initial?.cooldown_minutes ?? 60,
    enabled: initial?.enabled ?? true });
  const [cond, setCond] = useState<Record<string, unknown>>(initial?.condition || {});
  const [err, setErr] = useState<string | null>(null);
  const avail = new Set(meta.channels.filter((c) => c.available).map((c) => c.key));
  const m = useMutation({
    mutationFn: () => {
      const body = { ...f, name: f.name.trim(), description: f.description.trim() || null, condition: cond };
      return initial ? api.patch(`/admin/alert-rules/${initial.id}`, { ...body, kind: undefined }) : api.post("/admin/alert-rules", body);
    },
    onSuccess: () => { inval("adm-rules"); onClose(); }, onError: (e) => setErr(errorText(e)),
  });
  const recipients = Array.isArray(cond.recipients) ? (cond.recipients as string[]).join(", ") : "";
  return (
    <Modal title={initial ? t("adm.ar.edit") : t("adm.ar.new")} icon="bell" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!f.name.trim() || m.isPending} onClick={() => m.mutate()}>{t("common.save")}</button></>}>
      <div className="form-grid">
        <Field label={t("common.name")} full><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label={t("common.description")} full><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <Field label={t("adm.ar.kind")}><select className="select" value={f.kind} disabled={!!initial} onChange={(e) => setF({ ...f, kind: e.target.value })}>
          {meta.kinds.map((k) => <option key={k} value={k}>{t(`adm.ar.k.${k}` as Key)}</option>)}</select></Field>
        <Field label={t("common.severity")}><select className="select" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>
          {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{t(`sev.${s}` as Key)}</option>)}</select></Field>
        {f.kind === "epss_threshold" && <Field label={t("adm.ar.epss")} hint={t("adm.ar.epss_hint")}>
          <input className="input" type="number" min={0} max={1} step={0.05} value={Number(cond.epss ?? 0.7)} onChange={(e) => setCond({ ...cond, epss: Number(e.target.value) })} /></Field>}
        {f.kind === "exception_expiring" && <Field label={t("adm.ar.days")} hint={t("adm.ar.days_hint")}>
          <input className="input" type="number" min={1} max={365} value={Number(cond.days ?? 14)} onChange={(e) => setCond({ ...cond, days: Number(e.target.value) })} /></Field>}
        <Field label={t("adm.ar.cooldown")}><input className="input" type="number" min={0} value={f.cooldown_minutes} onChange={(e) => setF({ ...f, cooldown_minutes: Number(e.target.value) })} /></Field>
        <Field label={t("adm.ar.channels")} full hint={t("adm.ar.channels_hint")}>
          <div className="row wrap" style={{ gap: 14 }}>{meta.channels.map((c) => (
            <label key={c.key} className="check" title={c.available ? "" : t("adm.ar.unavailable")} style={{ opacity: c.available ? 1 : 0.5 }}>
              <input type="checkbox" checked={f.channels.includes(c.key)} disabled={c.key === "in_app" || !c.available}
                onChange={(e) => setF({ ...f, channels: e.target.checked ? [...f.channels, c.key] : f.channels.filter((x) => x !== c.key) })} />
              {t(`adm.ch.${c.key}` as Key)}{!c.available && <span className="tiny muted"> ({t("adm.ar.not_configured")})</span>}</label>))}</div>
        </Field>
        {f.channels.includes("email") && avail.has("email") && <Field label={t("adm.ar.recipients")} full>
          <input className="input" value={recipients} onChange={(e) => setCond({ ...cond, recipients: e.target.value.split(/[,;\s]+/).filter(Boolean) })} /></Field>}
        <Field label={t("common.enabled")}><Switch on={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={t("common.enabled")} /></Field>
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}

// ------------------------------------------------------------------ retention, SLA, freshness
type SettingRow = { value: Record<string, number | string>; updated_by?: string | null; updated_at?: string | null; source?: string };
type Settings = Record<string, SettingRow>;
const RET_KEYS = ["audit_days", "bundle_archive_days", "import_logs_days", "asset_history_days", "alerts_days", "reports_days", "revision_raw_days"];

export function RetentionCard() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["adm-settings"], queryFn: () => api.get<Settings>("/admin/settings") });
  const [ret, setRet] = useState<Record<string, number> | null>(null);
  const [sla, setSla] = useState<Record<string, number> | null>(null);
  const put = useMutation({ mutationFn: ({ key, body }: { key: string; body: Record<string, number> }) => api.put(`/admin/settings/${key}`, body),
    onSuccess: () => { toast(t("common.saved")); inval("adm-settings", "rem-summary"); setRet(null); setSla(null); }, onError: (e) => toast(errorText(e), "error") });
  const manage = can("admin.manage");
  return (
    <Card title={t("adm.ret.title")} subtitle={t("adm.ret.sub")} icon="database">
      <Q q={q} rows={6}>{(d) => {
        const r = ret ?? Object.fromEntries(RET_KEYS.map((k) => [k, Number(d.retention?.value?.[k] ?? 0)]));
        const s = sla ?? Object.fromEntries(["critical", "high", "medium", "low"].map((k) => [k, Number(d.sla_days?.value?.[k] ?? 0)]));
        const fr = d.freshness?.value || {};
        return (
          <div className="col" style={{ gap: 8 }}>
            <div className="adm-pol-row"><div><div className="small strong">{t("adm.ret.vuln")}</div><div className="tiny muted">{t("adm.ret.vuln_why")}</div></div>
              <Pill tone="info">{t("adm.ret.forever")}</Pill></div>
            {RET_KEYS.map((k) => (
              <div key={k} className="adm-pol-row"><div><div className="small strong">{t(`adm.ret.${k}` as Key)}</div><div className="tiny muted">{t(`adm.ret.${k}_d` as Key)}</div></div>
                <span className="row" style={{ gap: 4 }}><input className="input adm-num" type="number" min={0} value={r[k]} disabled={!manage}
                  onChange={(e) => setRet({ ...r, [k]: Number(e.target.value) })} /><span className="tiny muted">{t("common.days")}</span></span></div>
            ))}
            {manage && ret && <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn sm" onClick={() => setRet(null)}>{t("common.cancel")}</button>
              <button className="btn primary sm" disabled={put.isPending} onClick={() => put.mutate({ key: "retention", body: r })}>{t("adm.ret.save")}</button></div>}
            <div className="tiny muted">{t("adm.updated_by", { by: d.retention?.updated_by || "system", at: dateTime(d.retention?.updated_at) })}</div>

            <div className="section-title mt-2">{t("adm.sla.title")}</div>
            <div className="adm-sla-grid">{(["critical", "high", "medium", "low"] as const).map((b) => (
              <Field key={b} label={<Band value={b} sm />}><input className="input adm-num" type="number" min={1} max={730} value={s[b]} disabled={!manage} style={{ width: "100%" }}
                onChange={(e) => setSla({ ...s, [b]: Number(e.target.value) })} /></Field>))}</div>
            {manage && sla && <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn sm" onClick={() => setSla(null)}>{t("common.cancel")}</button>
              <button className="btn primary sm" disabled={put.isPending} onClick={() => put.mutate({ key: "sla_days", body: s })}>{t("adm.sla.save")}</button></div>}
            <div className="tiny muted">{t("adm.sla.note")}</div>

            <div className="section-title mt-2">{t("adm.fresh.title")}</div>
            <Kv items={[[t("adm.fresh.intel"), t("adm.fresh.hours", { n: String(fr.intelligence_stale_hours ?? "—") })],
              [t("adm.fresh.inv"), t("adm.fresh.hours", { n: String(fr.inventory_stale_hours ?? "—") })]]} />
            <div className="callout info small"><Icon name="info" /><div>{t("adm.fresh.ro", { src: d.freshness?.source || "config.yaml" })}</div></div>
          </div>
        );
      }}</Q>
    </Card>
  );
}

// ------------------------------------------------------------------ tags
interface Tag { id: number; name: string; category: string; color: string; description: string | null; uses: number }

export function TagsCard() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["adm-tags"], queryFn: () => api.get<Tag[]>("/admin/tags") });
  const [f, setF] = useState({ name: "", category: "custom", color: "#1B6B4A", description: "" });
  const [del, setDel] = useState<Tag | null>(null);
  const add = useMutation({ mutationFn: () => api.post("/admin/tags", { ...f, name: f.name.trim(), description: f.description || null }),
    onSuccess: () => { setF({ ...f, name: "", description: "" }); inval("adm-tags"); }, onError: (e) => toast(errorText(e), "error") });
  const rm = useMutation({ mutationFn: (x: Tag) => api.del(`/admin/tags/${x.id}`), onSuccess: () => { setDel(null); inval("adm-tags"); },
    onError: (e) => toast(errorText(e), "error") });
  const manage = can("admin.manage");
  return (
    <Card title={t("adm.tags.title")} subtitle={t("adm.tags.sub")} icon="tag">
      <Q q={q} rows={4}>{(list) => (
        <div className="col">
          {(["custom", "taxonomy"] as const).map((cat) => (
            <div key={cat}>
              <div className="section-title">{t(`adm.tags.${cat}` as Key)} <span className="tiny muted">({list.filter((x) => x.category === cat).length})</span></div>
              <div className="chips">
                {list.filter((x) => x.category === cat).map((x) => (
                  <span key={x.id} className="tag" title={x.description || ""}><i className="dot" style={{ background: x.color }} />{x.name}
                    <span className="tiny muted">{num(x.uses)}</span>
                    {manage && <button className="adm-x" aria-label={t("common.delete")} onClick={() => setDel(x)}><Icon name="close" size={12} /></button>}</span>))}
                {list.filter((x) => x.category === cat).length === 0 && <span className="small muted">{t("adm.tags.none")}</span>}
              </div>
            </div>
          ))}
          {manage && <form className="adm-tag-form" onSubmit={(e) => { e.preventDefault(); if (f.name.trim()) add.mutate(); }}>
            <input className="input" placeholder={t("adm.tags.name")} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={64} />
            <select className="select" value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}>
              <option value="custom">{t("adm.tags.custom")}</option><option value="taxonomy">{t("adm.tags.taxonomy")}</option></select>
            <input type="color" className="adm-color" value={f.color} onChange={(e) => setF({ ...f, color: e.target.value })} aria-label={t("adm.tags.color")} />
            <button className="btn primary sm" disabled={!f.name.trim() || add.isPending}>{t("common.create")}</button>
          </form>}
        </div>
      )}</Q>
      {del && <Confirm danger title={t("adm.tags.delete")} message={t("adm.tags.delete_q", { name: del.name, n: del.uses })} confirmLabel={t("common.delete")}
        busy={rm.isPending} onClose={() => setDel(null)} onConfirm={() => rm.mutate(del)} />}
    </Card>
  );
}

// ------------------------------------------------------------------ bundle verification keys
interface Trust { path: string; error?: string; imported_with_revoked_keys?: string[];
  keys: { key_id: string; status: string; fingerprint: string; not_before: string | null; not_after: string | null;
    revoked_at: string | null; comment: string | null; bundles_signed: number; refused: boolean }[] }

export function TrustCard() {
  const t = useT();
  const q = useQuery({ queryKey: ["adm-trust"], queryFn: () => api.get<Trust>("/bundles/trust") });
  return (
    <Card title={t("adm.trust.title")} subtitle={t("adm.trust.sub")} icon="lock" bodyClass="">
      <Q q={q} rows={3}>{(d) => (<>
        {d.error && <div className="callout danger small" style={{ margin: "0 16px 10px" }}>{d.error}</div>}
        {!!d.imported_with_revoked_keys?.length && <div className="callout danger small" style={{ margin: "0 16px 10px" }}>
          {t("adm.trust.revoked_used", { ids: d.imported_with_revoked_keys.join(", ") })}</div>}
        <DataTable rows={d.keys} rowKey={(r) => r.key_id} empty={t("adm.trust.none")} columns={[
          { key: "k", header: t("adm.trust.key"), render: (r) => <div><b className="mono small">{r.key_id}</b>
            <div className="sub">{r.comment || ""}</div></div> },
          { key: "f", header: t("adm.trust.fingerprint"), render: (r) => <div style={{ maxWidth: 200 }}><CopyText value={r.fingerprint} short /></div> },
          { key: "s", header: t("common.status"), render: (r) => <div><St s={r.status} />{r.refused && <div className="tiny" style={{ color: "var(--critical-text)" }}>{t("adm.trust.refused")}</div>}</div> },
          { key: "v", header: t("adm.trust.validity"), render: (r) => <span className="tiny nowrap">{date(r.not_before)} → {date(r.not_after)}{r.revoked_at && <div>{t("adm.trust.revoked_at", { at: date(r.revoked_at) })}</div>}</span> },
          { key: "b", header: t("adm.trust.signed"), num: true, render: (r) => num(r.bundles_signed) },
        ]} />
        <div className="callout info small" style={{ margin: "10px 16px 14px" }}><Icon name="info" />
          <div>{t("adm.trust.ro")} <span className="mono tiny">{d.path}</span></div></div>
      </>)}</Q>
    </Card>
  );
}

// ------------------------------------------------------------------ system info
interface SysInfo { product: string; project: string; version: string; environment: string; app_env: string; python: string;
  platform: string; config_files: string[]; database_ok: boolean; bundle_data_as_of: string | null; inventory_as_of: string | null }

export function SystemInfoCard() {
  const t = useT();
  const q = useQuery({ queryKey: ["adm-sysinfo"], queryFn: () => api.get<SysInfo>("/system/info") });
  return (
    <Card title={t("adm.sys.title")} subtitle={t("adm.sys.sub")} icon="settings">
      <Q q={q} rows={6}>{(d) => (
        <Kv items={[
          [t("adm.sys.product"), d.product],
          [t("common.version"), <b>{d.version}</b>],
          [t("adm.sys.app_env"), d.app_env],
          [t("adm.sys.environment"), d.environment],
          [t("adm.sys.bundle_as_of"), dateTime(d.bundle_data_as_of)],
          [t("adm.sys.inventory_as_of"), dateTime(d.inventory_as_of)],
          [t("adm.sys.database"), <YesNo v={d.database_ok} />],
          [t("adm.sys.runtime"), <span className="small">Python {d.python} · {d.platform}</span>],
          [t("adm.sys.config"), <span className="tiny mono">{d.config_files.join(", ") || "—"}</span>],
        ]} />
      )}</Q>
    </Card>
  );
}
