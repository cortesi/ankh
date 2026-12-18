import { Alert, Button, Field, FieldLabel, Input, Spinner } from "@ankh/ui";
import type { SignupQuestion } from "@ankh/types";
import { useEffect, useLayoutEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  asMessage,
  type PendingProvider,
  type ProviderIntent,
  type Provider,
  type SignInMethods,
} from "./api";
import { useAnkhApi, useAuth, notifySessionChange } from "./context";
import { answerError, SignupQuestionField } from "./question";
import { normalizeName, validateUsername, validateEmail } from "./validation";
import { SaveCodes } from "./recovery";
import { revokeWithProvider } from "./settings";

const names = { google: "Google", github: "GitHub" };
// Official icon from https://developers.google.com/identity/branding-guidelines
const googleIcon = new URL("./google.png", import.meta.url).href;

function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(operation: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await operation();
    } catch (caught) {
      setError(asMessage(caught));
    } finally {
      setBusy(false);
    }
  }
  return { busy, run, notice: error ? <Alert variant="error">{error}</Alert> : null };
}

export function ProviderButtons({
  intent,
  destination,
  target,
  include,
  exclude,
  invite,
  organization,
}: {
  intent: ProviderIntent;
  destination: string;
  target?: string;
  include?: readonly string[];
  exclude?: readonly string[];
  invite?: string | null;
  organization?: string | null;
}) {
  const { providers } = useAnkhApi();
  const { user, isLoading } = useAuth();
  const [available, setAvailable] = useState<Provider[]>([]);
  const { busy, run, notice } = useAction();
  const scoped = intent === "link" || intent === "revoke";
  useEffect(() => {
    let current = true;
    if (!providers) return;
    providers
      .list()
      .then(({ providers: list }) => {
        const choices = list.filter(
          (entry) =>
            (entry.provider === "google" || entry.provider === "github") &&
            entry[intent === "revoke" ? "login" : intent],
        );
        if (current) setAvailable(choices.map((item) => item.provider));
      })
      .catch(() => {
        if (current) setAvailable([]);
      });
    return () => {
      current = false;
    };
  }, [providers, intent, user?.id]);
  const visible = available.filter(
    (id) => (!include || include.includes(id)) && !exclude?.includes(id),
  );
  if (!visible.length || (scoped && !user)) return null;
  async function start(provider: Provider) {
    const { authorize_url } = await providers.start(
      provider,
      { intent, destination, target, invite_token: invite, org_invite_token: organization },
      scoped ? user?.id : undefined,
    );
    window.location.assign(authorize_url);
  }
  const action =
    intent === "login" ? "Sign in with" : intent === "signup" ? "Sign up with" : "Continue with";
  return (
    <div className="ankh-providers">
      {notice}
      {visible.map((provider) => (
        <button
          key={provider}
          type="button"
          className="ankh-provider"
          disabled={busy || isLoading}
          onClick={() => void run(() => start(provider))}
        >
          {provider === "google" && <img alt="" src={googleIcon} width="20" />}
          {action} {names[provider]}
        </button>
      ))}
    </div>
  );
}

export function ProviderError({ reason }: { reason: string }) {
  return (
    <Alert variant="error">
      {reason === "unknown"
        ? "This identity is not connected. Sign in with your existing method and connect it in Settings, or create an account."
        : "The request was canceled, expired or unavailable. Try again or use another sign-in method."}
    </Alert>
  );
}

// React Router retains the initial location in memory. Remove the email
// fragment from browser history before rendering any interactive steps.
function useCleanProviderLink() {
  const location = useLocation();
  useLayoutEffect(() => {
    if (
      location.pathname === window.location.pathname &&
      location.hash === window.location.hash &&
      location.search === window.location.search
    ) {
      window.history.replaceState(window.history.state, "", location.pathname);
    }
  }, [location]);
}

export function ProviderInvitation({ token, loginPath }: { token: string; loginPath: string }) {
  const { providers } = useAnkhApi();
  const { busy, run, notice } = useAction();
  useCleanProviderLink();
  return (
    <>
      {notice}
      <Button
        disabled={busy}
        onClick={() =>
          void run(async () => {
            await providers.invitation(token);
            window.location.replace(loginPath);
          })
        }
      >
        Accept sign-in test invitation
      </Button>
    </>
  );
}

interface ReturnProps {
  id: string;
  token: string | null;
  loginPath: string;
  reservedNames?: readonly string[];
}

export function ProviderReturn(props: ReturnProps) {
  useCleanProviderLink();
  const { providers } = useAnkhApi();
  const { user, isLoading } = useAuth();
  const [pending, setPending] = useState<PendingProvider | null>();
  const { id, token, loginPath } = props;
  useEffect(() => {
    if (isLoading) return;
    let current = true;
    setPending(undefined);
    providers.pending(id, user?.id).then(
      (result) => {
        if (current) setPending(result);
      },
      () => {
        if (current) setPending(null);
      },
    );
    return () => {
      current = false;
    };
  }, [providers, id, user?.id, isLoading]);
  if (pending === undefined || isLoading) return <Spinner />;
  const signup = pending?.intent === "signup";
  return (
    <>
      {!pending || (!signup && token) || signup === !!user ? (
        <Alert variant="error">
          This request expired or belongs to another browser or account. Return to the original
          browser or start again.
        </Alert>
      ) : signup ? (
        <Registration {...props} pending={pending} />
      ) : (
        <AccountAction id={id} pending={pending} />
      )}
      <Link to={loginPath}>Cancel and return</Link>
    </>
  );
}

function finish(destination: string) {
  if (
    !destination.startsWith("/") ||
    new URL(destination, window.location.origin).origin !== window.location.origin
  )
    throw new Error("Invalid destination.");
  notifySessionChange();
  window.location.replace(destination);
}

function AccountAction({ id, pending }: { id: string; pending: PendingProvider }) {
  const { user } = useAuth();
  const api = useAnkhApi();
  const { busy, run, notice } = useAction();
  const [proof, setProof] = useState("");
  const [code, setCode] = useState(false);
  const { provider, target, intent, email, username } = pending;
  const [methods, setMethods] = useState<SignInMethods | null>();
  useEffect(() => {
    if (!user || intent !== "link") return;
    let current = true;
    api.account.methods(user.id).then(
      (result) => {
        if (current) setMethods(result);
      },
      () => {
        if (current) setMethods(null);
      },
    );
    return () => {
      current = false;
    };
  }, [api, user?.id, intent]);
  if (!user) return null;
  if (intent === "link" && methods === undefined) return <Spinner />;
  if (methods === null)
    return (
      <Alert variant="error">Could not load your sign-in methods. Restart from Settings.</Alert>
    );
  const useCode = intent === "link" && (code || !methods?.password);
  if (useCode && (!methods || methods.recovery_codes <= 1))
    return (
      <Alert variant="error">
        Replace your recovery codes in Settings before connecting another account.
      </Alert>
    );
  const account = user.id;
  async function submit() {
    if (intent === "revoke" && target) {
      await revokeWithProvider(api, account, target, id);
      finish(pending.destination);
    } else if (intent === "link") {
      setProof("");
      if (!useCode) await api.providers.authenticate(id, account, proof);
      const result = await api.providers.complete(
        { id, provider, intent, recovery_code: useCode ? proof.trim() : undefined },
        account,
      );
      finish(result.destination);
    }
  }
  return (
    <form
      className="ankh-form"
      onSubmit={(e) => {
        e.preventDefault();
        void run(submit);
      }}
    >
      {notice}
      {intent === "link" ? (
        <>
          <p>
            Connect {names[provider]} {username || email} to {user.username} ({user.email})?
          </p>
          <Field>
            <FieldLabel htmlFor="provider-proof">
              {useCode ? "Unused recovery code" : "Current password"}
            </FieldLabel>
            <Input
              id="provider-proof"
              required
              autoComplete={useCode ? "off" : "current-password"}
              type="password"
              value={proof}
              onChange={(e) => setProof(e.target.value)}
            />
          </Field>
          {methods?.password && methods.recovery_codes > 1 && (
            <Button
              variant="ghost"
              disabled={busy}
              onClick={() => {
                setProof("");
                setCode(!code);
              }}
            >
              Use a {code ? "password" : "recovery code"}
            </Button>
          )}
          {useCode && (
            <p>Save the last code for recovery, replacing codes or closing the account.</p>
          )}
        </>
      ) : (
        <p>
          Sign {user.username} out of {target === "all" ? "all sessions and devices" : target}?
        </p>
      )}
      <Button type="submit" disabled={busy}>
        {intent === "link" ? "Connect account" : "Confirm sign-out"}
      </Button>
    </form>
  );
}

function Registration({
  id,
  token,
  pending,
  reservedNames,
}: ReturnProps & { pending: PendingProvider }) {
  const { providers, auth } = useAnkhApi();
  const { busy, run, notice } = useAction();
  const { provider, invited } = pending;
  const [email, setEmail] = useState(pending.email ?? "");
  const [username, setUsername] = useState(() =>
    pending.username && !validateUsername(pending.username, reservedNames)
      ? normalizeName(pending.username)
      : "",
  );
  const [question, setQuestion] = useState<SignupQuestion | null>(null);
  const [answer, setAnswer] = useState("");
  const [sent, setSent] = useState(false);
  const [codes, setCodes] = useState<string[]>();
  const [saved, setSaved] = useState(false);
  async function submit() {
    if (!token) {
      const error = validateEmail(email);
      if (error) throw new Error(error);
      await providers.contact(id, provider, email.trim().toLowerCase());
      setSent(true);
      return;
    }
    if (!codes) {
      if (!invited) {
        const status = await auth.getWaitlistStatus();
        setQuestion(status.waitlist_enabled ? status.question : null);
      }
      const verified = await providers.verify(id, provider, token);
      setCodes(verified.codes);
      return;
    }
    const error = validateUsername(username, reservedNames) || answerError(question, answer);
    if (error) throw new Error(error);
    if (!saved || !codes.length) throw new Error("Save your recovery codes first.");
    const result = await providers.complete({
      id,
      provider,
      intent: "signup",
      username: normalizeName(username),
      acknowledged: true,
      question_key: question?.key,
      answer: question ? answer.trim() : undefined,
    });
    finish(result.destination);
  }
  return (
    <form
      className="ankh-form"
      onSubmit={(e) => {
        e.preventDefault();
        void run(submit);
      }}
    >
      {notice}
      {codes ? (
        <>
          <Field>
            <FieldLabel htmlFor="provider-name">Username</FieldLabel>
            <Input
              autoComplete="username"
              required
              id="provider-name"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
            />
          </Field>
          {question && (
            <SignupQuestionField question={question} value={answer} onChange={setAnswer} />
          )}
          <SaveCodes codes={codes} saved={saved} onSave={setSaved} />
          <Button type="submit" disabled={busy || !saved}>
            Create account
          </Button>
        </>
      ) : token ? (
        <>
          <p>
            Confirm your email in the browser where you started signing up with {names[provider]}.
          </p>
          <Button type="submit" disabled={busy}>
            Confirm email
          </Button>
        </>
      ) : sent ? (
        <>
          <Alert>Check your email for the next step. Open the link in this browser.</Alert>
          <Button variant="secondary" onClick={() => setSent(false)}>
            Change email or resend
          </Button>
        </>
      ) : (
        <>
          <p>
            Choose a contact address for your new account. If you already have an account, sign in
            and connect {names[provider]} in Settings.
          </p>
          <Field>
            <FieldLabel htmlFor="provider-email">Email</FieldLabel>
            <Input
              id="provider-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </Field>
          <Button type="submit" disabled={busy}>
            Send verification email
          </Button>
        </>
      )}
    </form>
  );
}
