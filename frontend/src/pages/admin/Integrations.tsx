import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Icon } from "../../components/Icon";
import { Card, Confirm, CopyText, DataTable, Field, Modal, Pill, Q, Switch, errorText, useToast } from "../../components/ui";
import { api } from "../../lib/api";
import { ago, dateTime, duration, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { useRbacText } from "./Access";
import { St, TokenModal, useInval } from "./common";

interface Inventory {
  config: { enabled: boolean; intake_dir: string; scan_seconds: number; upload_max_mb: number };
  state: { status: string; last_success_at: string | null; last_attempt_at: string | null; last_error: string | null;
    last_error_code: string | null; consecutive_failures: number };
  runs: { id: number; status: string; started_at: string; finished_at: string | null; error: string | null;
    stats: { assets?: number; software?: number; installations?: number; removed_assets?: number; removed_installations?: number } }[];
}

export function InventoryCard() {
  const t = useT();
  const q = useQuery({ queryKey: ["adm-inventory"], queryFn: () => api.get<Inventory>("/admin/inventory"), refetchInterval: 30_000 });
  return (
    <Card title={t("adm.int.title")} subtitle={t("adm.int.sub")} icon="api">
      <Q q={q} rows={6}>{(d) => {
        const c = d.config;
        const st = d.state;
        return (
          <div className="adm-int">
            <div className="adm-int-head">
              <span className="adm-int-ic"><Icon name="database" /></span>
              <div className="grow"><b>{t("adm.inv.name")}</b><div className="small muted">{t("adm.inv.desc")}</div></div>
              {c.enabled ? <Pill tone={st.consecutive_failures ? "bad" : "ok"}>{st.consecutive_failures ? t("adm.inv.failing") : t("common.active")}</Pill>
                : <Pill tone="grey">{t("common.disabled")}</Pill>}
            </div>
            <div className="adm-int-rows">
              <div className="adm-ir"><span>{t("adm.inv.folder")}</span><div className="grow"><CopyText value={c.intake_dir} />
                <div className="small muted">{t("adm.inv.folder_note", { n: c.scan_seconds })}</div></div></div>
              <div className="adm-ir"><span>{t("adm.inv.last")}</span>
                <div className="grow row wrap"><St s={st.status === "ok" ? "ok" : st.status} />
                  <span className="small muted">{st.last_error || (st.last_success_at ? dateTime(st.last_success_at) : t("adm.inv.never"))}</span></div></div>
            </div>
            <div className="section-title mt-3">{t("adm.inv.runs")}</div>
            <DataTable rows={d.runs} rowKey={(r) => r.id} maxHeight={230} empty={t("adm.inv.no_runs")} columns={[
              { key: "id", header: "#", render: (r) => r.id },
              { key: "s", header: t("common.status"), render: (r) => <span title={r.error || ""}><St s={r.status} /></span> },
              { key: "a", header: t("adm.started"), render: (r) => <span className="small nowrap">{dateTime(r.started_at)}</span> },
              { key: "d", header: t("adm.duration"), num: true, render: (r) => <span className="small">{r.finished_at ? duration((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000) : "—"}</span> },
              { key: "h", header: t("common.assets"), num: true, render: (r) => num(r.stats.assets) },
              { key: "i", header: t("adm.inv.installations"), num: true, render: (r) => num(r.stats.installations) },
              { key: "r", header: t("adm.inv.removed"), num: true, render: (r) => num((r.stats.removed_assets ?? 0) + (r.stats.removed_installations ?? 0)) },
            ]} />
          </div>
        );
      }}</Q>
    </Card>
  );
}

// ------------------------------------------------------------------ service accounts
interface SvcAcc { id: number; name: string; description: string | null; permissions: string[]; status: string; token_prefix: string;
  type: string; created_by: string; created_at: string; last_used_at: string | null; expires_at: string | null; token?: string }
interface SvcList { inbound: SvcAcc[] }

export function ServiceAccountsCard({ permissions }: { permissions: { key: string; description: string }[] }) {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const q = useQuery({ queryKey: ["adm-svc"], queryFn: () => api.get<SvcList>("/admin/service-accounts") });
  const [edit, setEdit] = useState<SvcAcc | "new" | null>(null);
  const [token, setToken] = useState<SvcAcc | null>(null);
  const [rotate, setRotate] = useState<SvcAcc | null>(null);
  const status = useMutation({ mutationFn: (a: SvcAcc) => api.patch(`/admin/service-accounts/${a.id}`, { status: a.status === "active" ? "disabled" : "active" }),
    onSuccess: () => inval("adm-svc"), onError: (e) => toast(errorText(e), "error") });
  const rot = useMutation({ mutationFn: (a: SvcAcc) => api.post<SvcAcc>(`/admin/service-accounts/${a.id}/rotate`),
    onSuccess: (r) => { setRotate(null); setToken(r); inval("adm-svc"); }, onError: (e) => toast(errorText(e), "error") });
  return (
    <Card title={t("adm.sa.title")} subtitle={t("adm.sa.sub")} icon="key" bodyClass=""
      actions={<button className="btn outline sm" onClick={() => setEdit("new")}>+ {t("adm.sa.new")}</button>}>
      <Q q={q} rows={4}>{(d) => (<>
        <DataTable rows={d.inbound} rowKey={(r) => r.id} empty={t("adm.sa.none")} columns={[
          { key: "n", header: t("adm.sa.account"), render: (r) => <div><div className="strong">{r.name}</div><div className="sub">{r.description || "—"}</div></div> },
          { key: "t", header: t("common.type"), render: (r) => <div><Pill tone="info" sm>{t("adm.sa.bearer")}</Pill><div className="tiny muted mono">{r.token_prefix}…</div></div> },
          { key: "p", header: t("adm.sa.permissions"), render: (r) => <div className="adm-perms">{r.permissions.map((p) => <span key={p} className="tag">{p}</span>)}</div> },
          { key: "u", header: t("adm.sa.last_used"), render: (r) => <span className="small nowrap" title={dateTime(r.last_used_at)}>{r.last_used_at ? ago(r.last_used_at) : t("app.never")}</span> },
          { key: "s", header: t("common.status"), render: (r) => <span className="row nowrap" style={{ gap: 6 }}><Switch on={r.status === "active"} onChange={() => status.mutate(r)} label={t("common.status")} />
            <span className="small">{r.status === "active" ? t("common.active") : t("common.disabled")}</span></span> },
          { key: "a", header: "", render: (r) => <span className="row nowrap" style={{ gap: 4 }}>
            <button className="btn sm" onClick={() => setEdit(r)}>{t("common.edit")}</button>
            <button className="btn sm" onClick={() => setRotate(r)}><Icon name="refresh" />{t("adm.sa.rotate")}</button></span> },
        ]} />
      </>)}</Q>
      {edit && <SvcModal initial={edit === "new" ? null : edit} permissions={permissions} onClose={() => setEdit(null)} onCreated={setToken} />}
      {token?.token && <TokenModal name={token.name} token={token.token} onClose={() => setToken(null)} />}
      {rotate && <Confirm danger title={t("adm.sa.rotate_title", { name: rotate.name })} message={t("adm.sa.rotate_q")} confirmLabel={t("adm.sa.rotate")}
        busy={rot.isPending} onClose={() => setRotate(null)} onConfirm={() => rot.mutate(rotate)} />}
    </Card>
  );
}

function SvcModal({ initial, permissions, onClose, onCreated }: { initial: SvcAcc | null; permissions: { key: string; description: string }[];
  onClose: () => void; onCreated: (a: SvcAcc) => void }) {
  const t = useT();
  const inval = useInval();
  const [name, setName] = useState(initial?.name || "");
  const [desc, setDesc] = useState(initial?.description || "");
  const [perms, setPerms] = useState<string[]>(initial?.permissions || []);
  const [exp, setExp] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => initial ? api.patch<SvcAcc>(`/admin/service-accounts/${initial.id}`, { description: desc, permissions: perms })
      : api.post<SvcAcc>("/admin/service-accounts", { name: name.trim(), description: desc || null, permissions: perms, expires_at: exp ? new Date(exp).toISOString() : null }),
    onSuccess: (r) => { inval("adm-svc"); onClose(); if (!initial) onCreated(r); }, onError: (e) => setErr(errorText(e)),
  });
  const x = useRbacText();
  const allowed = permissions.filter((p) => p.key !== "users.manage");
  return (
    <Modal title={initial ? t("adm.sa.edit", { name: initial.name }) : t("adm.sa.new")} icon="key" wide onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!name.trim() || !perms.length || m.isPending} onClick={() => m.mutate()}>{initial ? t("common.save") : t("adm.sa.create_token")}</button>
    </>}>
      <div className="form-grid">
        <Field label={t("common.name")}><input className="input" value={name} disabled={!!initial} onChange={(e) => setName(e.target.value)} placeholder="reporting-service" /></Field>
        {!initial ? <Field label={t("adm.sa.expires")} hint={t("adm.sa.expires_hint")}><input className="input" type="date" value={exp} onChange={(e) => setExp(e.target.value)} /></Field> : <div />}
        <Field label={t("common.description")} full><input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} /></Field>
        <Field label={t("adm.sa.permissions")} full hint={t("adm.sa.perm_hint")}>
          <div className="adm-perm-grid">{allowed.map((p) => (
            <label key={p.key} className="check"><input type="checkbox" checked={perms.includes(p.key)}
              onChange={(e) => setPerms(e.target.checked ? [...perms, p.key] : perms.filter((x) => x !== p.key))} />
              <span><span className="mono small">{p.key}</span><div className="tiny muted">{x.perm(p.key, p.description)}</div></span></label>))}</div>
        </Field>
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}
