import { Alert, Button, Field, FieldLabel, Input } from "@ankh/ui";
import { useState } from "react";
import { asMessage, type AnkhApi } from "./api";
import { useAnkhApi, useAuth, notifySessionChange } from "./context";
import { validatePassword } from "./validation";

export function SaveCodes({
  codes,
  saved,
  onSave,
}: {
  codes: string[];
  saved: boolean;
  onSave: (saved: boolean) => void;
}) {
  return (
    <fieldset className="ankh-form">
      <legend>Save your recovery codes</legend>
      <p>
        Each code works once. Store these codes separately from your sign-in methods. You will not
        see them again.
      </p>
      <ul>
        {codes.map((code, index) => (
          <li key={index}>
            <code>{code}</code>
          </li>
        ))}
      </ul>
      <p>
        Keep a backup sign-in method. If you lose all sign-in methods and codes, you permanently
        lose access.
      </p>
      <label>
        <input type="checkbox" checked={saved} onChange={(event) => onSave(event.target.checked)} />{" "}
        I saved my new recovery codes
      </label>
    </fieldset>
  );
}

export function RecoveryForm() {
  const { account } = useAnkhApi();
  const { refresh } = useAuth();
  const [ticket, setTicket] = useState<Awaited<ReturnType<AnkhApi["account"]["startRecovery"]>>>();
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(form: HTMLFormElement, cancel: boolean) {
    if (busy) return;
    setBusy(true);
    setError("");
    const data = new FormData(form);
    try {
      if (!ticket) {
        const next = await account.startRecovery(
          String(data.get("identifier")).trim(),
          String(data.get("code")).trim(),
        );
        setTicket(next);
        return;
      }
      if (cancel) {
        await account.cancelRecovery(ticket.recovery_id);
      } else {
        if (!saved) throw new Error("Save your recovery codes first.");
        const password = String(data.get("password"));
        const problem = validatePassword(password);
        if (problem) throw new Error(problem);
        if (password !== data.get("repeat")) throw new Error("Passwords do not match");
        await account.completeRecovery(
          ticket.recovery_id,
          password,
          data.getAll("disconnect").map(String),
        );
      }
      setTicket(undefined);
      setSaved(false);
      if (!cancel) {
        notifySessionChange();
        await refresh();
      }
    } catch (caught) {
      setError(asMessage(caught));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      key={ticket?.recovery_id ?? "start"}
      className="ankh-form"
      onSubmit={(event) => {
        event.preventDefault();
        void submit(event.currentTarget, false);
      }}
    >
      {ticket ? (
        <>
          <p>
            Finish within ten minutes. Recovery ends previous sessions and replaces all recovery
            codes.
          </p>
          {ticket.providers.length > 0 ? (
            <fieldset>
              <legend>Disconnect compromised accounts</legend>
              <p>Leave trusted accounts unchecked. You can link a replacement later in Settings.</p>
              {ticket.providers.map((provider) => (
                <label key={provider}>
                  <input type="checkbox" name="disconnect" value={provider} /> Disconnect {provider}
                </label>
              ))}
            </fieldset>
          ) : null}
          <Field>
            <FieldLabel htmlFor="recover-password">New password</FieldLabel>
            <Input
              type="password"
              autoComplete="new-password"
              name="password"
              id="recover-password"
              required
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="recover-repeat">Confirm new password</FieldLabel>
            <Input
              type="password"
              autoComplete="new-password"
              name="repeat"
              id="recover-repeat"
              required
            />
          </Field>
          <SaveCodes codes={ticket.codes} saved={saved} onSave={setSaved} />
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={(event) => {
              if (event.currentTarget.form) void submit(event.currentTarget.form, true);
            }}
          >
            Cancel recovery
          </Button>
        </>
      ) : (
        <>
          <Field>
            <FieldLabel htmlFor="recover-identifier">Username or email</FieldLabel>
            <Input id="recover-identifier" name="identifier" autoComplete="username" required />
          </Field>
          <Field>
            <FieldLabel htmlFor="recover-code">Recovery code</FieldLabel>
            <Input id="recover-code" name="code" type="password" autoComplete="off" required />
          </Field>
        </>
      )}
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Button disabled={busy || (!!ticket && !saved)} type="submit">
        {ticket ? "Recover account" : "Use recovery code"}
      </Button>
    </form>
  );
}
