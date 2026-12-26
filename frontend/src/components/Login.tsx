import { useState } from "react";
import { Lock, LoaderCircle, User } from "lucide-react";
import { Button, Field, Input } from "./ui";
import { Aurora, BlurFade, DotPattern, Meteors, Spotlight, TextEffect, motion } from "./fx";
import { MacAdMark } from "./Brand";

export function LoginScreen({
  onLogin,
}: {
  onLogin: (u: string, p: string) => Promise<string | null>;
}) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    if (!username.trim() || !password || busy) return;
    setBusy(true);
    setError(null);
    const err = await onLogin(username.trim(), password);
    setBusy(false);
    if (err) setError(err);
  };

  return (
    <div className="relative grid min-h-full place-items-center overflow-hidden p-6">
      <Aurora />
      <DotPattern className="[mask-image:radial-gradient(520px_circle_at_center,white,transparent)] opacity-60" />
      <Meteors number={10} />

      <BlurFade duration={0.5} y={14} className="relative w-full max-w-[400px]">
        <Spotlight className="rounded-2xl">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
            className="glass relative flex flex-col gap-5 rounded-2xl border border-border p-7 shadow-[0_24px_70px_-30px_hsl(240_10%_2%/0.9)]"
          >
            <div className="flex flex-col items-center gap-3 text-center">
              <MacAdMark size={52} animate />
              <div>
                <h1 className="text-[22px] font-semibold tracking-[-0.02em]">
                  <TextEffect className="brand-gradient-text" delay={0.12}>
                    MacAdyton
                  </TextEffect>
                </h1>
                <p className="mt-1 text-[13px] text-muted-foreground">
                  Scans, cleans and sorts files — entirely on this Mac.
                </p>
              </div>
            </div>

            {error && (
              <motion.div
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
                className="rounded-md border border-danger/35 bg-danger/10 px-3 py-2 text-[13px] text-danger"
              >
                {error}
              </motion.div>
            )}

            <div className="flex flex-col gap-3.5">
              <Field label="Username">
                <div className="relative">
                  <User className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    className="pl-8.5"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                  />
                </div>
              </Field>
              <Field label="Password">
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    className="pl-8.5"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                    autoFocus
                  />
                </div>
              </Field>
            </div>

            <Button
              variant="primary"
              type="submit"
              className="h-10 w-full"
              disabled={busy || !username.trim() || !password}
            >
              {busy && <LoaderCircle className="animate-spin" />}
              {busy ? "Signing in…" : "Sign in"}
            </Button>

            <p className="rounded-md border border-border bg-muted/50 px-3 py-2 text-[12px] leading-relaxed text-muted-foreground">
              First run? The backend printed a generated admin password in its console.
            </p>
          </form>
        </Spotlight>
      </BlurFade>
    </div>
  );
}
