import { useEffect, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { Plus, Trash2, X } from "lucide-react";
import type { Layout, LayoutGroup, Toast } from "../lib/types";
import { API_BASE, errorDetail } from "../lib/utils";
import { Button, Checkbox, Field, Input } from "./ui";
import { AnimatedGroup, motion } from "./fx";

const SOURCE_OPTIONS = [
  { key: "downloads", label: "Downloads" },
  { key: "desktop", label: "Desktop" },
  { key: "documents", label: "Documents" },
];

export function LayoutEditor({
  layout,
  authFetch,
  onClose,
  onSaved,
  onCleared,
  onToast,
}: {
  layout: Layout | null;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  onClose: () => void;
  onSaved: (l: Layout) => void;
  onCleared: () => void;
  onToast: (kind: Toast["kind"], text: string) => void;
}) {
  const [groups, setGroups] = useState<LayoutGroup[]>(() =>
    layout && layout.groups.length
      ? layout.groups.map((g) => ({ ...g }))
      : [{ name: "", description: "", destination: "" }]
  );
  const [sources, setSources] = useState<string[]>(() =>
    layout?.sources?.length ? layout.sources : ["downloads", "desktop"]
  );
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const update = (i: number, patch: Partial<LayoutGroup>) =>
    setGroups((g) => g.map((x, k) => (k === i ? { ...x, ...patch } : x)));

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await authFetch(`${API_BASE}/api/layout`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ groups: groups.filter((g) => g.name.trim()), sources }),
      });
      const text = await res.text();
      if (!res.ok) {
        setError(errorDetail(text, res.status));
        return;
      }
      onSaved(JSON.parse(text) as Layout);
      onToast("ok", "Layout saved");
      onClose();
    } catch {
      setError("Could not reach the backend.");
    } finally {
      setSaving(false);
    }
  };

  const clear = async () => {
    const res = await authFetch(`${API_BASE}/api/layout`, { method: "DELETE" });
    if (res.ok) {
      onCleared();
      onToast("info", "Layout cleared");
      onClose();
    }
  };

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay asChild>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="fixed inset-0 z-80 bg-black/55 backdrop-blur-sm"
          />
        </Dialog.Overlay>
        <Dialog.Content asChild aria-label="Your layout">
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            transition={{ type: "spring", stiffness: 320, damping: 28 }}
            className="fixed left-1/2 top-1/2 z-90 flex max-h-[88vh] w-[min(680px,94vw)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-2xl border border-border bg-card shadow-[0_30px_80px_-30px_hsl(240_10%_2%/0.9)]"
          >
            <div className="flex items-start gap-3 border-b border-border p-5">
              <div className="flex-1">
                <Dialog.Title className="text-[15px] font-semibold">Your layout</Dialog.Title>
                <Dialog.Description className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
                  Say where each kind of file should live. Files are moved there from the folders
                  below, and you always review a plan first.
                </Dialog.Description>
              </div>
              <Button variant="ghost" size="iconSm" aria-label="Close" onClick={onClose}>
                <X />
              </Button>
            </div>

            <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto scrollbar-thin p-5">
              <AnimatedGroup className="flex flex-col gap-2.5">
                {groups.map((g, i) => (
                  <div
                    key={i}
                    className="flex items-end gap-2 rounded-xl border border-border bg-background/50 p-2.5"
                  >
                    <Field label="Name" className="w-[26%]">
                      <Input
                        value={g.name}
                        placeholder="e.g. Work"
                        onChange={(e) => update(i, { name: e.target.value })}
                        autoFocus={i === groups.length - 1 && !g.name}
                      />
                    </Field>
                    <Field label="What belongs here" className="flex-1">
                      <Input
                        value={g.description}
                        placeholder="optional, helps me decide"
                        onChange={(e) => update(i, { description: e.target.value })}
                      />
                    </Field>
                    <Field label="Folder" className="w-[30%]">
                      <Input
                        value={g.destination}
                        placeholder={`~/Organized/${g.name.trim() || "Name"}`}
                        onChange={(e) => update(i, { destination: e.target.value })}
                      />
                    </Field>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label="Remove group"
                      className="mb-0.5 text-muted-foreground hover:text-danger"
                      onClick={() => setGroups((x) => x.filter((_, k) => k !== i))}
                    >
                      <Trash2 />
                    </Button>
                  </div>
                ))}
              </AnimatedGroup>

              <div>
                <Button
                  size="sm"
                  onClick={() =>
                    setGroups((g) => [...g, { name: "", description: "", destination: "" }])
                  }
                  disabled={groups.length >= 10}
                >
                  <Plus /> Add group
                </Button>
              </div>

              <div>
                <h3 className="mb-2 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
                  Sort files from
                </h3>
                <div className="flex flex-wrap gap-2">
                  {SOURCE_OPTIONS.map((o) => {
                    const on = sources.includes(o.key);
                    return (
                      <label
                        key={o.key}
                        className={`flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-[13px] transition-colors ${
                          on ? "border-primary/40 bg-primary/10" : "border-border hover:bg-accent"
                        }`}
                      >
                        <Checkbox
                          checked={on}
                          onCheckedChange={(c) =>
                            setSources((s) => (c ? [...s, o.key] : s.filter((x) => x !== o.key)))
                          }
                        />
                        {o.label}
                      </label>
                    );
                  })}
                </div>
              </div>

              {error && (
                <div className="rounded-md border border-danger/35 bg-danger/10 px-3 py-2 text-[13px] text-danger">
                  {error}
                </div>
              )}
            </div>

            <div className="flex items-center gap-2 border-t border-border bg-muted/30 p-4">
              {layout && layout.groups.length > 0 && (
                <Button variant="danger" size="sm" onClick={clear}>
                  Clear layout
                </Button>
              )}
              <span className="flex-1" />
              <Button variant="ghost" size="sm" onClick={onClose}>
                Cancel
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={save}
                disabled={saving || !groups.some((g) => g.name.trim())}
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </motion.div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
