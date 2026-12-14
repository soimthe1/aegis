import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, type ReactNode } from "react";
import { api, setCsrf } from "./api";

export interface Me {
  username: string;
  display_name: string;
  role: string;
  role_label: string;
  title: string | null;
  permissions: string[];
  csrf_token: string | null;
  kind: string;
}

const AuthCtx = createContext<{ me: Me; can: (p: string) => boolean } | null>(null);

export function useMeQuery() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      const me = await api.get<Me>("/auth/me");
      if (me.csrf_token) setCsrf(me.csrf_token);
      return me;
    },
    retry: false,
    staleTime: 60_000,
  });
}

export function AuthProvider({ me, children }: { me: Me; children: ReactNode }) {
  const qc = useQueryClient();
  useEffect(() => {
    const onUnauthorized = () => qc.invalidateQueries({ queryKey: ["me"] });
    window.addEventListener("pgvm:unauthorized", onUnauthorized);
    return () => window.removeEventListener("pgvm:unauthorized", onUnauthorized);
  }, [qc]);
  return <AuthCtx.Provider value={{ me, can: (p) => me.permissions.includes(p) }}>{children}</AuthCtx.Provider>;
}

export function useAuth() {
  const c = useContext(AuthCtx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}
