import type { UserInfo } from "@ankh/types";
import { Field, FieldLabel, Input, Button, Alert } from "@ankh/ui";
import { useState, useId, createContext, useContext, type ReactNode } from "react";
import { ApiError, asMessage, type SignInMethods } from "./api";
import { useAnkhApi, notifySessionChange } from "./context";
import { ProviderButtons } from "./providers";

export const MethodsContext = createContext<{ methods?: SignInMethods; reload: () => void }>({
  reload: () => {},
});
export function SensitiveAction({
  user,
  label,
  children,
  apply,
  destructive = false,
  target,
  allowLast = false,
  requireCode = false,
  disabled = false,
}: {
  user: UserInfo;
  label: string;
  children?: ReactNode;
  apply: (code?: string) => Promise<string>;
  destructive?: boolean;
  target?: string;
  allowLast?: boolean;
  requireCode?: boolean;
  disabled?: boolean;
}) {
  const { account } = useAnkhApi();
  const { methods, reload } = useContext(MethodsContext);
  const [busy, setBusy] = useState(false);
  const [proof, setProof] = useState<"password" | "code" | null>(null);
  const [credential, setCredential] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const id = useId();
  const mode = requireCode ? "code" : proof;
  const last = !allowLast && methods?.recovery_codes === 1;
  const needsReplacement = last && mode === "code";
  function switchMode(next: "password" | "code") {
    setCredential("");
    setError("");
    setProof(next);
  }
  return (
    <>
      <form
        className="ankh-form"
        noValidate
        onSubmit={async (event) => {
          event.preventDefault();
          if (busy || disabled || needsReplacement) return;
          setBusy(true);
          setError("");
          setMessage("");
          try {
            if (mode === "password") {
              await account.authenticate(user.id, { password: credential });
              notifySessionChange();
              setMessage("Password verified. Review your change and submit it again.");
            } else {
              if (mode === "code" && !credential.trim())
                throw new Error("Enter your recovery code.");
              setMessage(await apply(mode === "code" ? credential.trim() : undefined));
              if (mode === "code") reload();
            }
            setProof(null);
          } catch (caught) {
            if (caught instanceof ApiError && caught.code === "reauth_required" && !mode) {
              switchMode(methods?.password === false ? "code" : "password");
            } else if (caught instanceof ApiError && caught.code === "last_code") {
              reload();
              setError("Save replacement recovery codes first.");
            } else setError(asMessage(caught));
          } finally {
            setCredential("");
            setBusy(false);
          }
        }}
      >
        {children}
        {needsReplacement ? (
          <Alert>Replace your recovery codes before using your last code for this change.</Alert>
        ) : mode ? (
          <Field>
            <FieldLabel htmlFor={id}>
              {mode === "code" ? "Recovery code" : "Current password"} for {user.email}
            </FieldLabel>
            <Input
              id={id}
              type="password"
              autoComplete={mode === "code" ? "off" : "current-password"}
              value={credential}
              onChange={(event) => setCredential(event.target.value)}
            />
          </Field>
        ) : null}
        {mode === "password" && methods?.recovery_codes ? (
          <Button type="button" variant="secondary" onClick={() => switchMode("code")}>
            Use a recovery code
          </Button>
        ) : null}
        {mode === "code" && methods?.password && !requireCode ? (
          <Button type="button" variant="secondary" onClick={() => switchMode("password")}>
            Use your password
          </Button>
        ) : null}
        {error ? <Alert variant="error">{error}</Alert> : null}
        {message ? <Alert variant="success">{message}</Alert> : null}
        <Button
          type="submit"
          variant={destructive && mode !== "password" ? "destructive" : "primary"}
          disabled={busy || disabled || needsReplacement}
        >
          {mode === "password" ? "Verify password" : label}
        </Button>
      </form>
      {target && mode && methods?.providers.length ? (
        <ProviderButtons
          intent="revoke"
          destination="/settings"
          target={target}
          include={methods.providers}
        />
      ) : null}
    </>
  );
}
