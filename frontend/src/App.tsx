import { useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { Link, Route, Routes } from "react-router-dom";
import logo from "./assets/brand/aegis_mark.svg";
import { Shell } from "./components/Shell";
import { Empty, ErrorBox, Loading, errorText } from "./components/ui";
import { api, ApiError, setCsrf } from "./lib/api";
import { AuthProvider, useMeQuery } from "./lib/auth";
import { useI18n } from "./lib/i18n";
import Dashboard from "./pages/Dashboard";

const ExposuresPage = lazy(() => import("./pages/exposures/ExposuresPage"));
const ExposureDetailPage = lazy(() => import("./pages/exposures/ExposureDetailPage"));
const VulnerabilitiesPage = lazy(() => import("./pages/vulnerabilities/VulnerabilitiesPage"));
const VulnerabilityDetailPage = lazy(() => import("./pages/vulnerabilities/VulnerabilityDetailPage"));
const AssetsPage = lazy(() => import("./pages/assets/AssetsPage"));
const AssetDetailPage = lazy(() => import("./pages/assets/AssetDetailPage"));
const SoftwarePage = lazy(() => import("./pages/software/SoftwarePage"));
const SoftwareDetailPage = lazy(() => import("./pages/software/SoftwareDetailPage"));
const MappingPage = lazy(() => import("./pages/mapping/MappingPage"));
const BundlesPage = lazy(() => import("./pages/bundles/BundlesPage"));
const BundleImportDetailPage = lazy(() => import("./pages/bundles/BundleImportDetailPage"));
const RemediationPage = lazy(() => import("./pages/remediation/RemediationPage"));
const CampaignDetailPage = lazy(() => import("./pages/remediation/CampaignDetailPage"));
const TaskDetailPage = lazy(() => import("./pages/remediation/TaskDetailPage"));
const ExceptionDetailPage = lazy(() => import("./pages/remediation/ExceptionDetailPage"));
const ReportsPage = lazy(() => import("./pages/reports/ReportsPage"));
const AdminPage = lazy(() => import("./pages/admin/AdminPage"));
const HealthPage = lazy(() => import("./pages/admin/HealthPage"));
const AlertsPage = lazy(() => import("./pages/admin/AlertsPage"));

function Login() {
  const { t, toggle } = useI18n();
  const qc = useQueryClient();
  const cfg = useQuery({ queryKey: ["auth-config"],
    queryFn: () => api.get<{ mode: string }>("/auth/config") });
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = async (username: string, pw: string) => {
    setErr(null);
    try {
      const r = await api.post<{ csrf_token: string }>("/auth/login", { username, password: pw });
      setCsrf(r.csrf_token);
      await qc.invalidateQueries({ queryKey: ["me"] });
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="login">
      <div className="card">
        <div className="row between">
          <div className="row" style={{ gap: 12 }}>
            <img src={logo} alt="" style={{ height: 48 }} />
            <div><div style={{ fontSize: 26, fontWeight: 750, lineHeight: 1 }}>{t("app.name")}</div>
              <div className="muted strong">{t("app.product")}</div></div>
          </div>
          <button className="btn sm" onClick={toggle}>{t("app.lang.toggle")}</button>
        </div>
        <h2 style={{ marginTop: 18 }}>{t("login.title")}</h2>
        <p className="muted">{t("login.subtitle")}</p>
        {cfg.isLoading && <Loading rows={3} />}
        {cfg.data?.mode === "ldap" && (
          <form className="col" onSubmit={(e) => { e.preventDefault(); submit(user, password); }}>
            <label className="field"><span className="field-label">{t("login.username")}</span>
              <input className="input" autoComplete="username" value={user} onChange={(e) => setUser(e.target.value)} /></label>
            <label className="field"><span className="field-label">{t("login.password")}</span>
              <input className="input" type="password" autoComplete="current-password" value={password}
                onChange={(e) => setPassword(e.target.value)} /></label>
            <button className="btn primary" type="submit" disabled={!user || !password}>{t("login.submit")}</button>
          </form>
        )}
        {err && <div className="callout danger mt-3">{t("login.failed")}: {err}</div>}
      </div>
    </div>
  );
}

function NotFound() {
  const { t } = useI18n();
  return <Empty title={t("app.not_found")}><Link to="/">{t("app.back_home")}</Link></Empty>;
}

export default function App() {
  const me = useMeQuery();
  if (me.isLoading) return <Loading rows={6} />;
  if (me.isError) {
    if (me.error instanceof ApiError && me.error.status === 401) return <Login />;
    return <ErrorBox error={me.error} onRetry={() => me.refetch()} />;
  }
  return (
    <AuthProvider me={me.data!}>
      <Shell>
        <Suspense fallback={<Loading rows={8} />}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/exposures" element={<ExposuresPage />} />
            <Route path="/exposures/:id" element={<ExposureDetailPage />} />
            <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="/vulnerabilities/:cve" element={<VulnerabilityDetailPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/assets/:id" element={<AssetDetailPage />} />
            <Route path="/software" element={<SoftwarePage />} />
            <Route path="/software/:id" element={<SoftwareDetailPage />} />
            <Route path="/mapping" element={<MappingPage />} />
            <Route path="/bundles" element={<BundlesPage />} />
            <Route path="/bundles/imports/:id" element={<BundleImportDetailPage />} />
            <Route path="/remediation" element={<RemediationPage />} />
            <Route path="/remediation/campaigns/:id" element={<CampaignDetailPage />} />
            <Route path="/remediation/tasks/:id" element={<TaskDetailPage />} />
            <Route path="/remediation/exceptions/:id" element={<ExceptionDetailPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/admin" element={<AdminPage />} />
            <Route path="/admin/health" element={<HealthPage />} />
            <Route path="/alerts" element={<AlertsPage />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </Suspense>
      </Shell>
    </AuthProvider>
  );
}
