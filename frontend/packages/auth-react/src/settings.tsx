import type { SignupQuestion, UserInfo } from "@ankh/types";
import {
  Alert,
  Button,
  Card,
  CardContent,
  Field,
  FieldDescription,
  FieldLabel,
  Input,
} from "@ankh/ui";
import {
  useCallback,
  useEffect,
  useId,
  useState,
  type ComponentProps,
  type ReactNode,
} from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { ApiError, asMessage } from "./api";
import {
  DefaultFrame,
  DeviceSessionsPanel,
  OrgMembersPanel,
  canManageOrg,
  type SharedPageProps,
} from "./components";
import { notifySessionChange, useAnkhApi, useAuth } from "./context";
import { EmailSettings } from "./email-settings";
import { useCleanLink } from "./links";
import { answerError, SignupQuestionField } from "./question";
import { isVerified, isWaitlisted } from "./standing";
import { validateEmail, validatePassword } from "./validation";

function useLoad<T>(read: () => Promise<T>) {
  const [result, setResult] = useState<{ value: T } | { error: string }>();
  const [attempt, setAttempt] = useState(0);
  const reload = () => setAttempt((i) => i + 1);
  useEffect(() => {
    let current = true;
    setResult(undefined);
    void read().then(
      (value) => {
        if (current) setResult({ value });
      },
      (caught) => {
        if (current) setResult({ error: asMessage(caught) });
      },
    );
    return () => {
      current = false;
    };
  }, [read, attempt]);
  if (result && "error" in result)
    return {
      notice: (
        <Alert variant="error">
          {result.error} <Button onClick={reload}>Retry</Button>
        </Alert>
      ),
      reload,
    };
  return { data: result?.value, reload, notice: result ? null : <p role="status">Loading…</p> };
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <Card id={id} tabIndex={-1} aria-labelledby={id + "-heading"}>
      <CardContent>
        <h2 id={id + "-heading"} className="ankh-card-title">
          {title}
        </h2>
        {children}
      </CardContent>
    </Card>
  );
}

// Keep the proposed change in its form. Renewing proof never submits it.
function SensitiveAction({
  user,
  label,
  children,
  apply,
  destructive = false,
}: {
  user: UserInfo;
  label: string;
  children?: ReactNode;
  apply: () => Promise<string>;
  destructive?: boolean;
}) {
  const { account } = useAnkhApi();
  const [busy, setBusy] = useState(false);
  const [proof, setProof] = useState(false);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const id = useId();
  return (
    <form
      className="ankh-form"
      noValidate
      onSubmit={async (event) => {
        event.preventDefault();
        if (busy) return;
        setBusy(true);
        setError("");
        setMessage("");
        try {
          if (proof) {
            await account.authenticate(user.id, { password });
            notifySessionChange();
            setPassword("");
            setProof(false);
            setMessage("Password verified. Review your change and submit it again.");
          } else setMessage(await apply());
        } catch (caught) {
          if (caught instanceof ApiError && caught.code === "reauth_required") {
            setProof(true);
          } else setError(asMessage(caught));
        } finally {
          setBusy(false);
        }
      }}
    >
      {children}
      {proof ? (
        <Field>
          <FieldLabel htmlFor={id}>Current password for {user.email}</FieldLabel>
          <Input
            id={id}
            autoComplete="current-password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </Field>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {message ? <Alert variant="success">{message}</Alert> : null}
      <Button
        type="submit"
        variant={destructive && !proof ? "destructive" : "primary"}
        disabled={busy}
      >
        {proof ? "Verify password" : label}
      </Button>
    </form>
  );
}

type SignedIn = { user: UserInfo };

export function AccountSection({ user }: SignedIn) {
  const { account } = useAnkhApi();
  const [email, setEmail] = useState("");
  return (
    <Section id="account" title="Account">
      <p>
        <strong>{user.username}</strong> · {user.email}
      </p>
      <p>
        {isVerified(user) ? "Email verified" : "Email unverified"} ·{" "}
        {isWaitlisted(user) ? "On the waitlist" : "Released"}
      </p>
      <SensitiveAction
        user={user}
        label="Request email change"
        apply={async () => {
          const problem = validateEmail(email);
          if (problem) throw new Error(problem);
          await account.changeEmail(user.id, { email: email.trim() });
          setEmail("");
          return "Check " + email.trim() + " for a confirmation link.";
        }}
      >
        <Field>
          <FieldLabel htmlFor="new-email">New email address</FieldLabel>
          <Input
            type="email"
            autoComplete="email"
            id="new-email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
          <FieldDescription>
            Your current address stays in use until you confirm the new one. Confirmation signs you
            out and ends optional subscriptions. Choose your updates again after signing in.
          </FieldDescription>
        </Field>
      </SensitiveAction>
    </Section>
  );
}

export function SecuritySection({ user, onChange }: SignedIn & { onChange?: () => void }) {
  const { account } = useAnkhApi();
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  return (
    <Section id="security" title="Security">
      <SensitiveAction
        user={user}
        label="Change password"
        apply={async () => {
          const problem = validatePassword(password);
          if (problem) throw new Error(problem);
          if (password !== repeat) throw new Error("Passwords do not match");
          await account.changePassword(user.id, { new_password: password });
          notifySessionChange();
          setPassword("");
          setRepeat("");
          onChange?.();
          return "Password changed. Other sessions have ended.";
        }}
      >
        <Field>
          <FieldLabel htmlFor="new-password">New password</FieldLabel>
          <Input
            type="password"
            autoComplete="new-password"
            id="new-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
          <FieldDescription>
            Use at least 15 characters. Changing your password signs out your other browsers and
            devices.
          </FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor="repeat-password">Confirm new password</FieldLabel>
          <Input
            type="password"
            autoComplete="new-password"
            id="repeat-password"
            value={repeat}
            onChange={(event) => setRepeat(event.target.value)}
          />
        </Field>
      </SensitiveAction>
      <Link to="/forgot-password">Recover your password by email</Link>
    </Section>
  );
}

function localTime(value: string) {
  return (
    <time dateTime={value} title={value}>
      {new Date(value).toLocaleString()}
    </time>
  );
}

export function WebSessionsPanel({ user }: SignedIn) {
  const { account } = useAnkhApi();
  const { clearAuthState } = useAuth();
  const [cursor, setCursor] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { data, notice, reload } = useLoad(
    useCallback(() => account.sessions(user.id, cursor), [user.id, cursor, account]),
  );
  return (
    <>
      {notice}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {data?.sessions.map((session) => (
        <div key={session.id} className="ankh-field">
          <strong>{session.current ? "This browser" : "Other browser"}</strong>
          <p>Created {localTime(session.created_at)}</p>
          <p>Last used {localTime(session.last_used_at)}</p>
          <p>Expires {localTime(session.expires_at)}</p>
          <Button
            disabled={busy}
            variant="secondary"
            onClick={async () => {
              setBusy(true);
              setError("");
              try {
                await account.revoke(user.id, session.id);
                if (session.current) clearAuthState();
                else reload();
              } catch (caught) {
                setError(asMessage(caught));
              } finally {
                setBusy(false);
              }
            }}
          >
            {session.current ? "Sign out here" : "Revoke browser session"}
          </Button>
        </div>
      ))}
      {data?.next_cursor ? (
        <Button disabled={busy} onClick={() => setCursor(data.next_cursor ?? undefined)}>
          Older sessions
        </Button>
      ) : null}
      {cursor ? (
        <Button disabled={busy} onClick={() => setCursor(undefined)}>
          Newest sessions
        </Button>
      ) : null}
    </>
  );
}

export function SessionsSection({ user }: SignedIn) {
  const { account } = useAnkhApi();
  const { clearAuthState } = useAuth();
  return (
    <Section id="sessions" title="Sessions">
      <WebSessionsPanel user={user} />
      <h3>Devices</h3>
      <DeviceSessionsPanel />
      <SensitiveAction
        user={user}
        label="Sign out everywhere"
        destructive
        apply={async () => {
          await account.logoutEverywhere(user.id);
          clearAuthState();
          return "";
        }}
      >
        <FieldDescription>
          End all browser and device sessions, including this one.
        </FieldDescription>
      </SensitiveAction>
    </Section>
  );
}

export function OrganizationsSection() {
  const { orgs } = useAnkhApi();
  const { data, notice } = useLoad(useCallback(() => orgs.listOrgs(), [orgs]));
  const [selected, setSelected] = useState("");
  const groups = data?.filter((org) => !org.is_personal);
  const group = groups?.find((org) => org.id === selected);
  return (
    <Section id="organizations" title="Organizations">
      {notice}
      {groups?.length === 0 ? <p>No organization memberships.</p> : null}
      {groups?.map((org) => (
        <Button
          key={org.id}
          variant="secondary"
          aria-expanded={selected === org.id}
          onClick={() => setSelected(selected === org.id ? "" : org.id)}
        >
          {org.display_name ?? org.name} · {org.role}
        </Button>
      ))}
      {group ? <OrgMembersPanel orgId={group.id} canManage={canManageOrg(group)} /> : null}
    </Section>
  );
}

export function AnswerSection({ user, question }: SignedIn & { question: SignupQuestion }) {
  const { account } = useAnkhApi();
  const { data, notice } = useLoad(useCallback(() => account.answer(user.id), [account, user.id]));
  const [draft, setDraft] = useState<string>();
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const answer = draft ?? data?.answer ?? "";
  return (
    <Section id="signup-answer" title="Signup answer">
      {notice ?? (
        <form
          className="ankh-form"
          noValidate
          onSubmit={async (e) => {
            e.preventDefault();
            if (busy) return;
            setBusy(true);
            setError("");
            setSaved(false);
            try {
              const problem = answerError(question, answer);
              if (problem) throw new Error(problem);
              await account.updateAnswer(user.id, {
                question_key: question.key,
                answer: answer.trim(),
              });
              setDraft(answer.trim());
              setSaved(true);
            } catch (caught) {
              setError(asMessage(caught));
            } finally {
              setBusy(false);
            }
          }}
        >
          <SignupQuestionField
            question={question}
            value={answer}
            onChange={(value) => {
              setSaved(false);
              setDraft(value);
            }}
          />
          {error ? <Alert variant="error">{error}</Alert> : null}
          {saved ? <Alert variant="success">Answer saved.</Alert> : null}
          <Button disabled={busy} type="submit">
            Save answer
          </Button>
        </form>
      )}
    </Section>
  );
}

export function ClosureSection({ user }: SignedIn) {
  const { account } = useAnkhApi();
  const { clearAuthState } = useAuth();
  const [confirmed, setConfirmed] = useState(false);
  const { data, notice } = useLoad(useCallback(() => account.preview(user.id), [account, user.id]));
  return (
    <Section id="closure" title="Close account">
      {notice}
      {data ? (
        <>
          <p>{data.retention}</p>
          <p>
            Memberships {data.memberships} · Browsers {data.web_sessions} · Devices{" "}
            {data.device_sessions}
          </p>
          {Object.entries(data.product).map(([name, count]) => (
            <p key={name}>
              {name} {count}
            </p>
          ))}
          {data.owned_organizations.length ? (
            <Alert>Transfer ownership first. {data.owned_organizations.join(", ")}</Alert>
          ) : !confirmed ? (
            <Button variant="secondary" onClick={() => setConfirmed(true)}>
              Review account closure
            </Button>
          ) : (
            <SensitiveAction
              destructive
              user={user}
              label="Permanently close account"
              apply={async () => {
                await account.close(user.id);
                clearAuthState();
                return "";
              }}
            >
              <FieldDescription>
                This closes {user.email} permanently. External files may take longer to remove.
              </FieldDescription>
              <Button variant="secondary" onClick={() => setConfirmed(false)}>
                Cancel
              </Button>
            </SensitiveAction>
          )}
        </>
      ) : null}
    </Section>
  );
}

export function AccountSettings({
  topics,
  children,
}: ComponentProps<typeof EmailSettings> & { children?: ReactNode }) {
  const { user } = useAuth();
  const { account } = useAnkhApi();
  const { hash } = useLocation();
  const { data, notice } = useLoad(account.capabilities);
  const [revision, setRevision] = useState(0);
  const organizations = data?.organizations && user && !isWaitlisted(user);
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.focus();
  }, [hash, data]);
  if (!user) return null;
  return (
    <div className="ankh-form ankh-settings" key={user.id}>
      <nav aria-label="Account settings" className="ankh-auth-links">
        <Link to="#account">Account</Link>
        <Link to="#security">Security</Link>
        <Link to="#sessions">Sessions</Link>
        {organizations ? <Link to="#organizations">Organizations</Link> : null}
        {data?.signup_question ? <Link to="#signup-answer">Signup answer</Link> : null}
        {data?.closure_retention ? <Link to="#closure">Close account</Link> : null}
      </nav>
      <AccountSection user={user} />
      <EmailSettings topics={topics} />
      <SecuritySection user={user} onChange={() => setRevision((i) => i + 1)} />
      <SessionsSection key={revision} user={user} />
      {notice}
      {data?.signup_question ? <AnswerSection question={data.signup_question} user={user} /> : null}
      {organizations ? <OrganizationsSection /> : null}
      {children}
      {data?.closure_retention ? <ClosureSection user={user} /> : null}
    </div>
  );
}

export function ConfirmEmailChangePage({
  frame = DefaultFrame,
  loginPath = "/login",
}: SharedPageProps) {
  useCleanLink();
  const [params] = useSearchParams();
  const token = params.get("token");
  const { account } = useAnkhApi();
  const { refresh } = useAuth();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  return frame({
    title: "Confirm email change",
    children: done ? (
      <>
        <Alert variant="success">
          Email changed. Sign in again and choose which updates to receive.
        </Alert>
        <Link to={loginPath}>Sign in</Link>
      </>
    ) : !token ? (
      <Alert variant="error">Open the link in your email.</Alert>
    ) : (
      <>
        <p>
          Confirm only if you requested this change. Confirmation ends existing sessions and
          optional email subscriptions.
        </p>
        {error ? <Alert variant="error">{error}</Alert> : null}
        <Button
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await account.confirmEmail({ token });
              setDone(true);
              notifySessionChange();
              await refresh();
            } catch (caught) {
              setError(asMessage(caught));
            } finally {
              setBusy(false);
            }
          }}
        >
          Confirm new address
        </Button>
      </>
    ),
  });
}
