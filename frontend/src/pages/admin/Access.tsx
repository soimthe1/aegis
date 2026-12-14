import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Icon } from "../../components/Icon";
import { Card, DataTable, Field, Modal, Switch, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, dateTime } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { useInval } from "./common";

export interface Roles { roles: { role: string; label: string; description: string; permissions: string[] }[]; permissions: { key: string; description: string }[] }
interface User { id: number; username: string; display_name: string; email: string | null; title: string | null; role: string; role_label: string;
  auth_source: string; active: boolean; last_login_at: string | null; created_at: string }

/** Translated role label / permission description, falling back to the API text. */
export function useRbacText() {
  const t = useT();
  const tr = (k: string, fallback: string) => { const v = t(k as Key); return v === k ? fallback : v; };
  return { role: (r: string, f: string) => tr(`adm.role.${r}`, f), roleDesc: (r: string, f: string) => tr(`adm.role.${r}_d`, f),
    perm: (p: string, f: string) => tr(`adm.perm.${p}`, f) };
}

export function RolesCard({ roles }: { roles: Roles }) {
  const t = useT();
  const { can } = useAuth();
  const x = useRbacText();
  const [users, setUsers] = useState(false);
  return (
    <Card title={t("adm.roles.title")} subtitle={t("adm.roles.sub")} icon="users" bodyClass=""
      actions={can("users.manage") && <button className="btn outline sm" onClick={() => setUsers(true)}><Icon name="users" />{t("adm.users.manage")}</button>}>
      <div className="table-wrap" style={{ maxHeight: 470 }}>
        <table className="table adm-matrix">
          <thead><tr><th>{t("adm.roles.permission")}</th>{roles.roles.map((r) => <th key={r.role} className="center" title={x.roleDesc(r.role, r.description)}>
            <div>{x.role(r.role, r.label)}</div><div className="tiny muted" style={{ fontWeight: 400 }}>{x.roleDesc(r.role, r.description)}</div></th>)}</tr></thead>
          <tbody>{roles.permissions.map((p) => (
            <tr key={p.key}><td><div className="small strong">{x.perm(p.key, p.description)}</div><div className="tiny muted mono">{p.key}</div></td>
              {roles.roles.map((r) => <td key={r.role} className="center">{r.permissions.includes(p.key)
                ? <span className="adm-yes"><Icon name="check" size={14} /></span> : <span className="muted">–</span>}</td>)}</tr>))}</tbody>
        </table>
      </div>
      <div className="tiny muted" style={{ padding: "8px 16px 12px" }}>{t("adm.roles.fixed")}</div>
      {users && <UsersModal roles={roles} onClose={() => setUsers(false)} />}
    </Card>
  );
}

function UsersModal({ roles, onClose }: { roles: Roles; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { me } = useAuth();
  const x = useRbacText();
  const cfg = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<{ mode: string }>("/auth/config") });
  const q = useQuery({ queryKey: ["adm-users"], queryFn: () => api.get<User[]>("/admin/users") });
  const [create, setCreate] = useState(false);
  const upd = useMutation({ mutationFn: ({ id, body }: { id: number; body: Partial<User> }) => api.patch(`/admin/users/${id}`, body),
    onSuccess: () => { toast(t("common.saved")); inval("adm-users"); }, onError: (e) => toast(errorText(e), "error") });
  return (
    <Modal title={t("adm.users.title")} icon="users" wide onClose={onClose}
      footer={<><span className="small muted grow">{t("adm.users.auth_mode", { m: cfg.data?.mode || "—" })}</span>
        <button className="btn" onClick={onClose}>{t("common.close")}</button>
        <button className="btn primary" onClick={() => setCreate(true)}>+ {t("adm.users.new")}</button></>}>
      <DataTable rows={q.data} loading={q.isLoading} rowKey={(r) => r.id} maxHeight={480} columns={[
        { key: "u", header: t("adm.users.user"), render: (r) => <div><div className="strong">{r.display_name}</div>
          <div className="sub mono">{r.username}{r.email ? ` · ${r.email}` : ""}</div></div> },
        { key: "ti", header: t("adm.users.title_col"), render: (r) => <span className="small">{r.title || "—"}</span> },
        { key: "r", header: t("adm.users.role"), render: (r) => <select className="select" style={{ height: 30, width: 170, fontSize: 12.5 }} value={r.role}
          disabled={r.username === me.username || upd.isPending} onChange={(e) => upd.mutate({ id: r.id, body: { role: e.target.value } })}>
          {roles.roles.map((ro) => <option key={ro.role} value={ro.role}>{x.role(ro.role, ro.label)}</option>)}</select> },
        { key: "src", header: t("adm.users.source"), render: (r) => <span className="tag">{r.auth_source}</span> },
        { key: "l", header: t("adm.users.last_login"), render: (r) => <span className="small nowrap" title={dateTime(r.last_login_at)}>{r.last_login_at ? ago(r.last_login_at) : t("app.never")}</span> },
        { key: "a", header: t("common.active"), render: (r) => <Switch on={r.active} disabled={r.username === me.username || upd.isPending}
          onChange={(v) => upd.mutate({ id: r.id, body: { active: v } })} label={t("common.active")} /> },
      ]} />
      {create && <NewUserModal roles={roles} local={false} onClose={() => setCreate(false)} />}
    </Modal>
  );
}

function NewUserModal({ roles, local, onClose }: { roles: Roles; local: boolean; onClose: () => void }) {
  const t = useT();
  const inval = useInval();
  const x = useRbacText();
  const [f, setF] = useState({ username: "", display_name: "", email: "", title: "", role: "read_only", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const m = useMutation({ mutationFn: () => api.post("/admin/users", { ...f, email: f.email || null, title: f.title || null, display_name: f.display_name || null,
    password: local ? f.password : null }), onSuccess: () => { inval("adm-users"); onClose(); }, onError: (e) => setErr(errorText(e)) });
  return (
    <Modal title={t("adm.users.new")} icon="user" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!f.username.trim() || (local && f.password.length < 12) || m.isPending} onClick={() => m.mutate()}>{t("common.create")}</button></>}>
      <div className="form-grid">
        <Field label={t("login.username")}><input className="input" value={f.username} onChange={set("username")} autoFocus /></Field>
        <Field label={t("adm.users.display_name")}><input className="input" value={f.display_name} onChange={set("display_name")} /></Field>
        <Field label={t("adm.users.email")}><input className="input" type="email" value={f.email} onChange={set("email")} /></Field>
        <Field label={t("adm.users.title_col")}><input className="input" value={f.title} onChange={set("title")} /></Field>
        <Field label={t("adm.users.role")}><select className="select" value={f.role} onChange={set("role")}>
          {roles.roles.map((r) => <option key={r.role} value={r.role}>{x.role(r.role, r.label)}</option>)}</select></Field>
        {local ? <Field label={t("login.password")} hint={t("adm.users.pw_hint")}><input className="input" type="password" autoComplete="new-password" value={f.password} onChange={set("password")} /></Field>
          : <div className="small muted" style={{ alignSelf: "end" }}>{t("adm.users.no_pw")}</div>}
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}
