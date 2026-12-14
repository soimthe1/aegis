// The one input the application needs: upload a software catalogue CSV (full snapshot of the estate).
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../../components/Icon";
import { errorText, useToast } from "../../components/ui";
import { api } from "../../lib/api";
import { num } from "../../lib/format";
import { useT } from "../../lib/i18n";

export function InventoryUploadButton({ primary = false }: { primary?: boolean }) {
  const t = useT();
  const toast = useToast();
  const qc = useQueryClient();
  const upload = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return api.upload<{ assets: number; installations: number }>("/assets/inventory/upload", fd); },
    onSuccess: (r) => { toast(t("ast.inventory_uploaded", { assets: num(r.assets), installations: num(r.installations) })); qc.invalidateQueries(); },
    onError: (e) => toast(errorText(e), "error"),
  });
  return (
    <label className={`btn ${primary ? "primary" : ""}`} title={t("ast.upload_inventory_note")} aria-disabled={upload.isPending}>
      <Icon name="upload" />{upload.isPending ? t("ast.uploading") : t("ast.upload_inventory")}
      <input type="file" accept=".csv" hidden disabled={upload.isPending}
        onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) upload.mutate(f); }} />
    </label>
  );
}
