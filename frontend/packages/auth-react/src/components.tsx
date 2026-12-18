import { SensitiveAction } from "./sensitive";
import { isVerified, isWaitlisted } from "./standing";
import {
  useCleanLink,
  invitePath,
  resume,
  rememberRequest,
  forgetRequest,
  pendingRequest,
} from "./links";
import { ProviderButtons, ProviderReturn, ProviderError, ProviderInvitation } from "./providers";
import { RecoveryForm } from "./recovery";
import { answerError, SignupQuestionField } from "./question";
import type {
  UserInfo,
  WaitlistStatusResponse,
  VerificationStatus,
  VerifyEmailResponse,
  DeviceSessionInfo,
  InviteInfo,
  MemberInfo,
  OrgInfo,
} from "@ankh/types";
import { useEffect, useState, useRef, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, useLocation, useNavigate, useSearchParams } from "react-router-dom";

import {
  Alert,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  Input,
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@ankh/ui";

import { ApiError, type AnkhApi, asMessage } from "./api";
import { useOptionalAuth } from "./auth-context";
import { useAnkhApi, useAuth, useCurrentOrg, notifySessionChange } from "./context";
import {
  ORG_DISPLAY_NAME_MAX_LENGTH,
  normalizeName,
  validateEmail,
  validateLoginIdentifier,
  validateOrgDisplayName,
  validateOrgName,
  validatePassword,
  validateUsername,
} from "./validation";

export interface FrameProps {
  title: string;
  description?: ReactNode;
  children: ReactNode;
}

export type FrameComponent = (props: FrameProps) => ReactNode;
export type Notify = (message: string, variant?: "success" | "error") => void;

export interface SharedPageProps {
  frame?: FrameComponent;
  dashboardPath?: string;
  loginPath?: string;
  signupPath?: string;
  forgotPasswordPath?: string;
  resolveRedirect?: (state: unknown) => string;
}

export interface PanelProps {
  className?: string;
  emptyMessage?: string;
  formatDate?: (value: string) => string;
  notify?: Notify;
}

export interface OrgMembersPanelProps extends PanelProps {
  canManage?: boolean;
  orgId: string;
}

export interface DeviceSessionsPanelProps extends PanelProps {}

export interface NewOrgFormProps {
  className?: string;
  onCreated?: (org: OrgInfo) => void | Promise<void>;
  notify?: Notify;
  /** Namespace names that the product reserves beyond Ankh's shared list. */
  reservedNames?: readonly string[];
}

export interface SignupPageProps extends SharedPageProps {
  initialEmail?: string;
  waitlistTitle?: string;
  waitlistDescription?: ReactNode;
  onComplete?: (user: UserInfo) => string;

  /** Namespace names that the product reserves beyond Ankh's shared list. */
  reservedNames?: readonly string[];
}

export interface VerificationBannerProps {
  resendId?: string;
  className?: string;
  notify?: Notify;
}

type VerificationResult = "idle" | "error" | "unavailable" | VerifyEmailResponse;
const verificationRequests = new WeakMap<AnkhApi, Map<string, Promise<VerificationResult>>>();

function verify(api: AnkhApi, token: string, refresh?: () => Promise<void>) {
  let inFlight = verificationRequests.get(api);
  if (!inFlight) {
    inFlight = new Map();
    verificationRequests.set(api, inFlight);
  }
  const existing = inFlight.get(token);
  if (existing) return existing;
  const request = pendingRequest();
  const result = api.auth
    .verifyEmail({ token, request })
    .then(
      async (response) => {
        notifySessionChange();
        await refresh?.();
        const next = response.next_step;
        const shouldResume =
          request &&
          pendingRequest() === request &&
          response.matched_session &&
          (next === invitePath(request) ||
            next === "/authorize-device?request=" + encodeURIComponent(request));
        if (request && response.matched_session) forgetRequest(request);
        return { ...response, next_step: shouldResume ? next : null };
      },
      (caught) =>
        caught instanceof ApiError && caught.status === 503
          ? ("unavailable" as const)
          : ("error" as const),
    )
    .finally(() => inFlight.delete(token));
  inFlight.set(token, result);
  return result;
}

export function DefaultFrame({ children, description, title }: FrameProps) {
  return (
    <Card className="ankh-auth-card">
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        {description ? <CardDescription>{description}</CardDescription> : null}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

export function LoginPage({
  dashboardPath = "/dashboard",
  forgotPasswordPath = "/forgot-password",
  frame = DefaultFrame,
  loginPath = "/login",
  reservedNames,
  resolveRedirect = defaultResolveRedirect(dashboardPath, loginPath),
  signupPath = "/signup",
}: SharedPageProps & { reservedNames?: readonly string[] }) {
  const { login, user, isLoading } = useAuth();
  const location = useLocation();
  const [busy, setBusy] = useState(false);
  const [searchParams] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  const destination = resolveSafeRedirect(
    searchParams.get("redirect"),
    resolveRedirect(location.state),
    loginPath,
  );

  const fragment = new URLSearchParams(location.hash.slice(1));
  const invitation = fragment.get("provider_invitation");
  if (invitation)
    return frame({
      title: "Test sign-in",
      children: <ProviderInvitation token={invitation} loginPath={loginPath} />,
    });
  const flow = fragment.get("provider_flow") ?? searchParams.get("provider_flow");
  const token = fragment.get("provider_verify");
  if (flow || token)
    return frame({
      title: "Confirm your account",
      children: (
        <ProviderReturn
          key={location.key}
          id={flow ?? ""}
          token={token}
          loginPath={loginPath}
          reservedNames={reservedNames}
        />
      ),
    });
  const failure = searchParams.get("provider_error");
  if (failure && user)
    return frame({
      title: "Sign-in request failed",
      children: (
        <>
          <ProviderError reason={failure} />
          <Link to={loginPath}>Continue</Link>
        </>
      ),
    });
  if (user) {
    return isServerPath(destination) ? (
      <ServerRedirect to={destination} />
    ) : (
      <Navigate replace to={destination} />
    );
  }

  if (searchParams.has("recover"))
    return frame({
      title: "Recover your account",
      children: (
        <>
          <RecoveryForm />
          <Link to={loginPath}>Return to sign in</Link>
        </>
      ),
    });
  return frame({
    title: "Sign in",
    description: "Use your email or username to continue.",
    children: (
      <>
        {failure ? <ProviderError reason={failure} /> : null}
        <ProviderButtons intent="login" destination={destination} />
        <Notice error={error} />
        <form
          className="ankh-form"
          noValidate
          onSubmit={async (event) => {
            event.preventDefault();
            const identifierError = validateLoginIdentifier(email);
            if (identifierError) {
              setError(identifierError);
              return;
            }
            if (!password.trim()) {
              setError("Password is required");
              return;
            }
            setError(null);
            if (busy || isLoading) return;
            setBusy(true);
            try {
              await login(email, password);
            } catch (caught) {
              setError(asMessage(caught));
            } finally {
              setBusy(false);
            }
          }}
        >
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="login-email">Email or Username</FieldLabel>
              <Input
                autoComplete="username"
                id="login-email"
                onChange={(event) => setEmail(event.target.value)}
                type="text"
                value={email}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="login-password">Password</FieldLabel>
              <Input
                autoComplete="current-password"
                id="login-password"
                onChange={(event) => setPassword(event.target.value)}
                type="password"
                value={password}
              />
            </Field>
          </FieldGroup>
          <Button id="login-submit" disabled={busy || isLoading} type="submit">
            Log in
          </Button>
          <nav className="ankh-auth-links">
            <Link
              to={
                destination.startsWith("/accept-org-invite?")
                  ? destination
                  : resume(signupPath, destination)
              }
            >
              Need an account?
            </Link>
            <Link to={forgotPasswordPath}>Forgot password?</Link>
            <Link to={resume(loginPath, destination) + "&recover=1"}>Use a recovery code</Link>
          </nav>
        </form>
      </>
    ),
  });
}

function useRegistration({ reservedNames = [], initialEmail = "" }: SignupPageProps) {
  const { auth } = useAnkhApi();
  const { signup, isLoading } = useAuth();
  const [params] = useSearchParams();
  const [status, setStatus] = useState<WaitlistStatusResponse | null>(null);
  const [retry, setRetry] = useState(0);
  const [failed, setFailed] = useState(false);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [answer, setAnswer] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<UserInfo | null>(null);
  const invite = params.get("invite");
  const organization = params.get("organization");
  const waiting = !!status?.waitlist_enabled && !invite && !organization;
  const question = waiting ? (status?.question ?? null) : null;
  useEffect(() => {
    let current = true;
    void auth.getWaitlistStatus().then(
      (result) => {
        if (current) {
          setStatus(result);
          setFailed(false);
        }
      },
      (caught) => {
        if (current) {
          setFailed(true);
          setError(asMessage(caught));
        }
      },
    );
    return () => {
      current = false;
    };
  }, [auth, retry]);
  function reload() {
    setFailed(false);
    setStatus(null);
    setRetry((i) => i + 1);
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !status || isLoading) return;
    const problems = [
      ["signup-email", validateEmail(email)],
      ["signup-username", validateUsername(username, reservedNames)],
      ["signup-password", validatePassword(password)],
      ["signup-confirm-password", password !== confirmPassword ? "Passwords do not match" : null],
      ["signup-note", answerError(question, answer)],
    ] as const;
    for (const [field, problem] of problems) {
      if (problem) {
        document.getElementById(field)?.focus();
        setError(problem);
        return;
      }
    }
    setBusy(true);
    setError(null);
    try {
      const account = await signup({
        username: normalizeName(username),
        email: email.trim().toLowerCase(),
        password,
        invite_token: invite,
        org_invite_token: organization,
        question_key: question?.key ?? null,
        answer: question ? answer.trim() : null,
      });
      if (organization) forgetRequest(organization);
      setCreated(account);
    } catch (caught) {
      setError(asMessage(caught));
      reload();
    } finally {
      setBusy(false);
    }
  }
  return {
    username,
    setUsername,
    email,
    setEmail,
    password,
    setPassword,
    confirmPassword,
    setConfirmPassword,
    answer,
    setAnswer,
    error,
    busy: busy || !status || isLoading,
    failed,
    waiting,
    question,
    created,
    submit,
    reload,
    organization,
  };
}

export function SignupPage(props: SignupPageProps) {
  const {
    dashboardPath = "/dashboard",
    frame = DefaultFrame,
    loginPath = "/login",
    waitlistTitle,
    waitlistDescription,
    onComplete,
  } = props;
  const { user } = useAuth();
  const [params] = useSearchParams();
  useCleanLink();
  const controller = useRegistration(props);
  const {
    email,
    setEmail,
    username,
    setUsername,
    password,
    setPassword,
    confirmPassword,
    setConfirmPassword,
    waiting,
    question,
    created,
    organization,
  } = controller;
  const redirect = resolveSafeRedirect(params.get("redirect"), "", loginPath);
  if (
    [params.has("invite"), params.has("org_invite"), params.has("organization")].filter(Boolean)
      .length > 1
  )
    return frame({
      title: "Conflicting invitations",
      children: <Alert variant="error">Open one invitation at a time.</Alert>,
    });
  if (params.has("org_invite")) return <AcceptOrgInvitePage {...props} />;
  if (created || user) {
    const account = user ?? created!;
    if (!created && organization) return <Navigate replace to={invitePath(organization)} />;
    if (!redirect && !onComplete && created && isWaitlisted(account) && !isVerified(account))
      return frame({
        title: "Check your email",
        children: <WaitlistConfirmEmail email={account.email} />,
      });
    const path = redirect || onComplete?.(account) || dashboardPath;
    return isServerPath(path) ? <ServerRedirect to={path} /> : <Navigate replace to={path} />;
  }
  const loginTarget = organization ? invitePath(organization) : redirect;
  return frame({
    title: waiting && waitlistTitle ? waitlistTitle : "Create account",
    description: waiting ? waitlistDescription : null,
    children: (
      <>
        {waiting && !waitlistDescription ? (
          <Alert>
            Signups are waitlisted right now. Create an account and confirm your email to join the
            waitlist. We will email you when your spot is ready.
          </Alert>
        ) : null}
        {organization ? (
          <Alert>Creating an account accepts your organization invitation.</Alert>
        ) : null}
        {!controller.failed && (
          <ProviderButtons
            intent="signup"
            destination={loginTarget || dashboardPath}
            invite={params.get("invite")}
            organization={organization}
          />
        )}
        <Notice error={controller.error} />
        {controller.failed ? <Button onClick={controller.reload}>Retry</Button> : null}
        <form className="ankh-form" noValidate onSubmit={controller.submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="signup-email">Email</FieldLabel>
              <Input
                autoComplete="email"
                id="signup-email"
                onChange={(event) => setEmail(event.target.value)}
                type="email"
                value={email}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="signup-username">Username</FieldLabel>
              <Input
                autoComplete="username"
                id="signup-username"
                onChange={(event) => setUsername(event.target.value)}
                type="text"
                value={username}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="signup-password">Password</FieldLabel>
              <Input
                autoComplete="new-password"
                id="signup-password"
                onChange={(event) => setPassword(event.target.value)}
                type="password"
                value={password}
              />
              <FieldDescription>Use at least 15 characters.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="signup-confirm-password">Confirm password</FieldLabel>
              <Input
                autoComplete="new-password"
                id="signup-confirm-password"
                onChange={(event) => setConfirmPassword(event.target.value)}
                type="password"
                value={confirmPassword}
              />
            </Field>
            {question ? (
              <SignupQuestionField
                question={question}
                value={controller.answer}
                onChange={controller.setAnswer}
              />
            ) : null}
          </FieldGroup>
          <Button id="signup-submit" disabled={controller.busy} type="submit">
            {waiting && waitlistTitle ? waitlistTitle : "Sign up"}
          </Button>
          <nav className="ankh-auth-links">
            <Link to={loginTarget ? resume(loginPath, loginTarget) : loginPath}>
              Already have an account?
            </Link>
          </nav>
        </form>
      </>
    ),
  });
}

export function ForgotPasswordPage({
  frame = DefaultFrame,
  loginPath = "/login",
}: SharedPageProps) {
  const api = useAnkhApi();
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);

  return frame({
    title: "Forgot password",
    description: "Enter your email and we will send a reset link if an account exists.",
    children: (
      <>
        <Notice
          error={error}
          success={submitted ? "If an account exists, a reset link is on its way." : null}
        />
        {!submitted ? (
          <form
            className="ankh-form"
            noValidate
            onSubmit={async (event) => {
              event.preventDefault();
              const emailError = validateEmail(email);
              if (emailError) {
                setError(emailError);
                return;
              }
              setError(null);
              try {
                await api.auth.requestPasswordReset(email.trim().toLowerCase());
                setSubmitted(true);
              } catch (caught) {
                setError(asMessage(caught));
              }
            }}
          >
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="forgot-email">Email</FieldLabel>
                <Input
                  autoComplete="email"
                  id="forgot-email"
                  onChange={(event) => setEmail(event.target.value)}
                  type="email"
                  value={email}
                />
              </Field>
            </FieldGroup>
            <Button id="forgot-submit" type="submit">
              Send reset email
            </Button>
          </form>
        ) : null}
        <Link to={loginPath}>Back to sign in</Link>
      </>
    ),
  });
}

export function ResetPasswordPage({ frame = DefaultFrame, loginPath = "/login" }: SharedPageProps) {
  const api = useAnkhApi();
  useCleanLink();
  const { clearAuthState } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") ?? "";
  const [retry, setRetry] = useState(0);
  const [tokenState, setTokenState] = useState<"checking" | "valid" | "invalid" | "unavailable">(
    "checking",
  );
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    if (!token) {
      setTokenState("invalid");
      return;
    }
    let current = true;
    setTokenState("checking");
    void api.auth
      .validateResetToken(token)
      .then((valid) => {
        if (current) {
          setTokenState(valid ? "valid" : "invalid");
        }
      })
      .catch((caught) => {
        if (current) {
          setTokenState("unavailable");
          setError(asMessage(caught));
        }
      });
    return () => {
      current = false;
    };
  }, [api, token, retry]);

  return frame({
    title: "Reset password",
    children:
      tokenState === "checking" ? (
        <Alert>
          <Spinner /> Checking reset link...
        </Alert>
      ) : tokenState === "unavailable" ? (
        <Alert variant="error">
          {error} <Button onClick={() => setRetry((i) => i + 1)}>Retry</Button>
        </Alert>
      ) : tokenState === "invalid" ? (
        <>
          <Alert variant="error">This reset link is invalid or expired.</Alert>
          <Link to={loginPath}>Back to sign in</Link>
        </>
      ) : (
        <>
          <Notice error={error} />
          <form
            className="ankh-form"
            onSubmit={async (event) => {
              event.preventDefault();
              const passwordError = validatePassword(password);
              if (passwordError) {
                setError(passwordError);
                return;
              }
              if (password !== confirmPassword) {
                setError("Passwords do not match");
                return;
              }
              setError(null);
              try {
                await api.auth.resetPassword(token, password);
                clearAuthState();
                navigate(loginPath);
              } catch (caught) {
                setError(asMessage(caught));
              }
            }}
          >
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="reset-password">New password</FieldLabel>
                <Input
                  autoComplete="new-password"
                  id="reset-password"
                  onChange={(event) => setPassword(event.target.value)}
                  type="password"
                  value={password}
                />
              </Field>
              <FieldDescription>Use at least 15 characters.</FieldDescription>
              <Field>
                <FieldLabel htmlFor="reset-confirm-password">Confirm password</FieldLabel>
                <Input
                  autoComplete="new-password"
                  id="reset-confirm-password"
                  onChange={(event) => setConfirmPassword(event.target.value)}
                  type="password"
                  value={confirmPassword}
                />
              </Field>
            </FieldGroup>
            <Button id="reset-submit" type="submit">
              Save new password
            </Button>
          </form>
        </>
      ),
  });
}

export interface WaitlistConfirmEmailProps {
  resendId?: string;
  className?: string;
  /** Address that the verification mail went to. */
  email: string;
  notify?: Notify;
}

/**
 * Tell a waitlisted account that is not verified to confirm its email address,
 * after which it is on the waitlist, and offer a resend of the mail.
 */
export function WaitlistConfirmEmail({
  className,
  email,
  notify,
  resendId,
}: WaitlistConfirmEmailProps) {
  return (
    <div className={className} id="waitlist-confirm-email">
      <p>
        Check <strong>{email}</strong> for a confirmation link. Confirm your address. Your account
        is then on the waitlist, and we'll email you when it's ready.
      </p>
      <VerificationBanner notify={notify} resendId={resendId} />
    </div>
  );
}

export function VerifyEmailPage(props: SharedPageProps & { waitlistPath?: string }) {
  const location = useLocation();
  useCleanLink();
  return <Verification key={location.key} {...props} />;
}

function Verification({
  dashboardPath = "/dashboard",
  frame = DefaultFrame,
  waitlistPath,
}: SharedPageProps & { waitlistPath?: string }) {
  const api = useAnkhApi();
  const auth = useOptionalAuth();
  const refresh = auth?.refresh;
  const [params] = useSearchParams();
  const token = params.get("token");
  const [retry, setRetry] = useState(0);
  const [status, setStatus] = useState<VerificationResult>(token ? "idle" : "error");
  useEffect(() => {
    if (!token) return;
    let current = true;
    setStatus("idle");
    void verify(api, token, refresh).then((result) => {
      if (current) setStatus(result);
    });
    return () => {
      current = false;
    };
  }, [api, refresh, token, retry]);
  const waiting = typeof status === "object" && status.matched_session && isWaitlisted(auth?.user);
  if (typeof status === "object" && status.next_step)
    return <Navigate replace to={status.next_step} />;
  if (waiting && waitlistPath && isVerified(auth?.user))
    return <Navigate replace to={waitlistPath} />;
  return frame({
    title: "Verify email",
    children: (
      <>
        {typeof status === "object" ? (
          <>
            <Alert variant="success">Your email has been verified.</Alert>
            {!status.matched_session ? (
              <p>Return to the browser where you started to continue.</p>
            ) : waiting ? (
              <Alert id="verify-email-waitlisted">
                You're on the waitlist. We'll email you when your account is ready.
              </Alert>
            ) : null}
          </>
        ) : status === "unavailable" ? (
          <Alert variant="error">
            Service temporarily unavailable.{" "}
            <Button onClick={() => setRetry((i) => i + 1)}>Retry</Button>
          </Alert>
        ) : status === "error" ? (
          <Alert variant="error">This verification link is invalid or expired.</Alert>
        ) : (
          <Alert>
            <Spinner /> Checking your verification link...
          </Alert>
        )}
        <Link to={dashboardPath}>Return to dashboard</Link>
      </>
    ),
  });
}

export function Waitlist({
  frame = DefaultFrame,
  resendId,
}: {
  frame?: FrameComponent;
  resendId?: string;
}) {
  const { user } = useAuth();
  if (!user || !isWaitlisted(user)) return null;
  const Frame = frame;
  return (
    <Frame title={isVerified(user) ? "You're on the waitlist" : "Check your email"}>
      {isVerified(user) ? (
        <p>
          We will email <strong>{user.email}</strong> when your account is ready.
        </p>
      ) : (
        <WaitlistConfirmEmail className="ankh-form" email={user.email} resendId={resendId} />
      )}
    </Frame>
  );
}

const verificationCopy: Record<string, string> = {
  queued: "Your verification email is queued.",
  running: "Your verification email is being sent.",
  accepted: "Check your inbox for a verification link.",
  quarantined: "We could not send the last verification email.",
  uncertain: "Delivery is uncertain. Check your inbox before requesting another link.",
  cancelled: "The last verification request was canceled.",
  expired: "Your last verification link expired.",
  verified: "Your email has been verified.",
};

export function VerificationBanner({
  className,
  notify,
  resendId = "resend-verification-button",
}: VerificationBannerProps) {
  const { auth } = useAnkhApi();
  const id = useOptionalAuth()?.user?.id;
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState<VerificationStatus>();
  useEffect(() => {
    let current = true;
    void auth.verificationStatus(id).then(
      (result) => {
        if (current) setStatus(result);
      },
      (caught) => {
        if (current) setError(asMessage(caught));
      },
    );
    return () => {
      current = false;
    };
  }, [auth, id, attempt]);
  const cooldown = status?.resend_after_seconds ?? 0;
  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setTimeout(
      () => setStatus((value) => value && { ...value, resend_after_seconds: 0 }),
      cooldown * 1000,
    );
    return () => window.clearTimeout(timer);
  }, [cooldown]);
  function check() {
    setStatus(undefined);
    setError("");
    setAttempt((i) => i + 1);
  }
  const verified = status?.state === "verified";
  return (
    <Alert className={className}>
      {!verified ? <span>Your email is not verified yet. </span> : null}
      {status ? <span>{verificationCopy[status.state]} </span> : null}
      {cooldown > 0 ? <span>Wait before requesting another email. </span> : null}
      {!verified ? (
        <Button
          id={resendId}
          disabled={busy || !status || cooldown > 0}
          onClick={async () => {
            if (busy || cooldown > 0 || !status) return;
            setBusy(true);
            try {
              await auth.resendVerification(id);
              notify?.("Verification email requested.", "success");
              check();
            } catch (caught) {
              const message = asMessage(caught);
              setError(message);
              notify?.(message, "error");
            } finally {
              setBusy(false);
            }
          }}
          size="sm"
          variant="ghost"
        >
          Resend verification email
        </Button>
      ) : null}
      {error ? (
        <span role="alert">
          {error} <Button onClick={check}>Check again</Button>
        </span>
      ) : null}
    </Alert>
  );
}

export function AcceptOrgInvitePage({
  frame = DefaultFrame,
  loginPath = "/login",
  signupPath = "/signup",
  dashboardPath,
}: SharedPageProps) {
  const { orgs } = useAnkhApi();
  const { user, isLoading, logout } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  useCleanLink();
  const token = params.get("token") ?? params.get("org_invite");
  const request = params.get("request");
  const [inviteInfo, setInviteInfo] = useState<{ request: string; name: string } | null>(null);
  const details = inviteInfo?.request === request ? inviteInfo.name : null;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState(0);
  const pending = useRef<{ token: string; result: ReturnType<typeof orgs.beginOrgInvite> } | null>(
    null,
  );
  useEffect(() => {
    setInviteInfo(null);
    setError(null);
    let current = true;
    async function read() {
      try {
        if (token) {
          if (pending.current?.token !== token)
            pending.current = { token, result: orgs.beginOrgInvite(token) };
          const start = await pending.current.result;
          if (current) void navigate(invitePath(start.request), { replace: true });
        } else if (request) {
          const invite = await orgs.getOrgInviteDetails(request);
          if (current) setInviteInfo({ request, name: invite.org_display_name ?? invite.org_name });
        } else setError("This invite link is invalid or expired.");
      } catch (caught) {
        if (current) {
          pending.current = null;
          setError(asMessage(caught));
        }
      }
    }
    void read();
    return () => {
      current = false;
    };
  }, [orgs, request, token, navigate, retry]);
  useEffect(() => {
    if (request && !token && details && user && !isVerified(user)) rememberRequest(request);
  }, [request, token, details, user]);
  return frame({
    title: "Organization invite",
    children: (
      <>
        <Notice error={error} />
        {error && !details && (token || request) ? (
          <Button onClick={() => setRetry((i) => i + 1)}>Retry</Button>
        ) : null}
        {request && details && !isLoading ? (
          <>
            <p>You were invited to join {details}.</p>
            {user ? (
              <>
                <p>Signed in as {user.email}.</p>
                <Button
                  disabled={busy}
                  id="accept-org-invite"
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const org = await orgs.acceptOrgInvite(request, user.id);
                      forgetRequest(request);
                      void navigate(
                        isWaitlisted(user) || dashboardPath
                          ? (dashboardPath ?? "/dashboard")
                          : `/orgs/${org.id}`,
                        { replace: true },
                      );
                    } catch (caught) {
                      setError(asMessage(caught));
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  Accept invite
                </Button>
                <Button
                  disabled={busy}
                  variant="secondary"
                  onClick={() =>
                    void logout().then(
                      () => forgetRequest(request),
                      () => {},
                    )
                  }
                >
                  Switch account
                </Button>
              </>
            ) : (
              <nav className="ankh-auth-links">
                <Link to={resume(loginPath, invitePath(request))}>Log in</Link>
                <Link to={signupPath + "?organization=" + encodeURIComponent(request)}>
                  Create account
                </Link>
              </nav>
            )}
          </>
        ) : null}
        {!error && !details ? <Spinner /> : null}
      </>
    ),
  });
}

export function NewOrgForm({ className, notify, onCreated, reservedNames = [] }: NewOrgFormProps) {
  const api = useAnkhApi();
  const { reload, setCurrentOrgId } = useCurrentOrg();
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [error, setError] = useState<string | null>(null);

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Create organization</CardTitle>
      </CardHeader>
      <CardContent>
        <Notice error={error} />
        <form
          className="ankh-form"
          onSubmit={async (event) => {
            event.preventDefault();
            const normalizedName = normalizeName(name);
            const nameError = validateOrgName(normalizedName, reservedNames);
            const trimmedDisplayName = displayName.trim();
            const displayNameError = validateOrgDisplayName(trimmedDisplayName);
            if (nameError || displayNameError) {
              setError(nameError ?? displayNameError);
              return;
            }
            setError(null);
            try {
              const org = await api.orgs.createOrg({
                name: normalizedName,
                display_name: trimmedDisplayName || null,
              });
              await reload();
              setCurrentOrgId(org.id);
              await onCreated?.(org);
              notify?.(`Created ${org.display_name ?? org.name}.`, "success");
            } catch (caught) {
              setError(asMessage(caught));
            }
          }}
        >
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="org-name">Name</FieldLabel>
              <Input id="org-name" onChange={(event) => setName(event.target.value)} value={name} />
              <FieldDescription>
                Organization names use lowercase letters, numbers, and hyphens.
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="org-display-name">Display name</FieldLabel>
              <Input
                id="org-display-name"
                maxLength={ORG_DISPLAY_NAME_MAX_LENGTH}
                onChange={(event) => setDisplayName(event.target.value)}
                value={displayName}
              />
            </Field>
          </FieldGroup>
          <Button id="org-submit" type="submit">
            Create organization
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

export function OrgMembersPanel({
  canManage = false,
  className,
  emptyMessage = "No members yet.",
  formatDate = defaultFormatDate,
  notify,
  orgId,
}: OrgMembersPanelProps) {
  const api = useAnkhApi();
  const [members, setMembers] = useState<MemberInfo[]>([]);
  const [invites, setInvites] = useState<InviteInfo[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    void (async () => {
      try {
        const [nextMembers, nextInvites] = await Promise.all([
          api.orgs.listOrgMembers(orgId),
          canManage ? api.orgs.listOrgInvites(orgId).catch(() => []) : Promise.resolve([]),
        ]);
        if (!current) {
          return;
        }
        setMembers(nextMembers);
        setInvites(canManage ? nextInvites : []);
        setError(null);
      } catch (caught) {
        if (!current) {
          return;
        }
        setMembers([]);
        setInvites([]);
        setError(asMessage(caught));
      }
    })();
    return () => {
      current = false;
    };
  }, [api, canManage, orgId]);

  return (
    <div className={className}>
      <Notice error={error} />
      <Card>
        <CardHeader>
          <CardTitle>Members</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Member</TableHead>
                <TableHead>Role</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {members.length === 0 ? (
                <EmptyRow colSpan={3}>{emptyMessage}</EmptyRow>
              ) : (
                members.map((member) => (
                  <TableRow key={member.user_id}>
                    <TableCell>
                      <strong>{member.username}</strong>
                      <div>{member.email}</div>
                    </TableCell>
                    <TableCell>{member.role}</TableCell>
                    <TableCell>
                      {canManage && member.role !== "owner" ? (
                        <Button
                          aria-label={`Remove ${member.username}`}
                          onClick={async () => {
                            try {
                              await api.orgs.removeOrgMember(orgId, member.user_id);
                              setMembers((current) =>
                                current.filter((item) => item.user_id !== member.user_id),
                              );
                              setError(null);
                              notify?.(`Removed ${member.username}.`, "success");
                            } catch (caught) {
                              const message = asMessage(caught);
                              setError(message);
                              notify?.(message, "error");
                            }
                          }}
                          variant="destructive"
                        >
                          Remove
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      {canManage ? (
        <Card>
          <CardHeader>
            <CardTitle>Invites</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Email</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {invites.length === 0 ? (
                  <EmptyRow colSpan={3}>No pending invites.</EmptyRow>
                ) : (
                  invites.map((invite) => (
                    <TableRow key={invite.id}>
                      <TableCell>{invite.email}</TableCell>
                      <TableCell>{formatDate(invite.expires_at)}</TableCell>
                      <TableCell>
                        <Button
                          aria-label={`Cancel invite for ${invite.email}`}
                          onClick={async () => {
                            try {
                              await api.orgs.cancelInvite(orgId, invite.id);
                              setInvites((current) =>
                                current.filter((item) => item.id !== invite.id),
                              );
                              setError(null);
                              notify?.(`Cancelled invite for ${invite.email}.`, "success");
                            } catch (caught) {
                              const message = asMessage(caught);
                              setError(message);
                              notify?.(message, "error");
                            }
                          }}
                          variant="destructive"
                        >
                          Cancel
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <form className="ankh-inline-form" onSubmit={(event) => submitInvite(event)}>
              <Input
                id="org-invite-email"
                onChange={(event) => setInviteEmail(event.target.value)}
                placeholder="Email address"
                value={inviteEmail}
              />
              <Button id="org-invite-submit" type="submit">
                Invite
              </Button>
            </form>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );

  async function submitInvite(event: FormEvent) {
    event.preventDefault();
    const emailError = validateEmail(inviteEmail);
    if (emailError) {
      setError(emailError);
      return;
    }
    try {
      const invite = await api.orgs.inviteToOrg(orgId, inviteEmail.trim().toLowerCase());
      setInvites((current) => [...current, invite]);
      setInviteEmail("");
      setError(null);
      notify?.(`Invited ${invite.email}.`, "success");
    } catch (caught) {
      setError(asMessage(caught));
    }
  }
}

export function DeviceSessionsPanel({
  className,
  emptyMessage = "No devices yet.",
  formatDate = defaultFormatDate,
  notify,
}: DeviceSessionsPanelProps) {
  const api = useAnkhApi();
  const currentUser = useOptionalAuth()?.user;
  const userId = currentUser?.id;
  const [sessions, setSessions] = useState<DeviceSessionInfo[] | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    setSessions(null);
    setError(null);
    void api.deviceSessions
      .listDeviceSessions(userId)
      .then((nextSessions) => {
        if (current) {
          setSessions(nextSessions);
          setError(null);
        }
      })
      .catch((caught) => {
        if (current) {
          setError(asMessage(caught));
        }
      });
    return () => {
      current = false;
    };
  }, [api, userId, attempt]);

  return (
    <div className={className}>
      <Notice error={error} success={message} />
      {sessions ? (
        <ul className="ankh-form" aria-label="Device sessions">
          {sessions.length === 0 ? (
            <li>{emptyMessage}</li>
          ) : (
            sessions.map((session) => (
              <li key={session.id} className="ankh-field">
                <strong>{session.device_name}</strong>
                <p>
                  {session.platform} · {session.status}
                </p>
                <p>
                  Last used{" "}
                  <time dateTime={session.last_used_at}>{formatDate(session.last_used_at)}</time>
                </p>
                <p>
                  Expires{" "}
                  <time dateTime={session.expires_at}>{formatDate(session.expires_at)}</time>
                </p>
                {currentUser ? (
                  <SensitiveAction
                    user={currentUser}
                    target={"device:" + session.id}
                    destructive
                    label="Revoke"
                    apply={async (code) => {
                      await api.deviceSessions.revokeDeviceSession(
                        session.id,
                        currentUser.id,
                        code ? { code } : undefined,
                      );
                      setSessions(
                        (items) => items?.filter((item) => item.id !== session.id) ?? null,
                      );
                      const text = "Revoked " + session.device_name + ".";
                      if (notify) notify(text, "success");
                      else setMessage(text);
                      return "";
                    }}
                  />
                ) : (
                  <Button
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      setMessage("");
                      try {
                        await api.deviceSessions.revokeDeviceSession(session.id, userId);
                        setSessions(
                          (current) => current?.filter((item) => item.id !== session.id) ?? null,
                        );
                        setError(null);
                        if (notify) notify(`Revoked ${session.device_name}.`, "success");
                        else setMessage(`Revoked ${session.device_name}.`);
                      } catch (caught) {
                        const message = asMessage(caught);
                        setError(message);
                        notify?.(message, "error");
                      } finally {
                        setBusy(false);
                      }
                    }}
                    variant="destructive"
                  >
                    Revoke
                  </Button>
                )}
              </li>
            ))
          )}
        </ul>
      ) : error ? (
        <Button onClick={() => setAttempt((n) => n + 1)}>Retry</Button>
      ) : (
        <Spinner />
      )}
    </div>
  );
}

export function canManageOrg(org: OrgInfo) {
  return org.role === "owner" || org.role === "admin";
}

export function useOrg(id: string | null | undefined, enabled = true) {
  const api = useAnkhApi();
  const { setCurrentOrgId } = useCurrentOrg();
  // The result for one id. The org is loading until a result for the current
  // id arrives, so a page never shows a missing org, or the previous org, while
  // a request is in flight.
  const [loaded, setLoaded] = useState<{
    id: string;
    org: OrgInfo | null;
    error: string | null;
  } | null>(null);

  useEffect(() => {
    if (!enabled || !id) {
      return;
    }
    let current = true;
    void api.orgs
      .getOrg(id)
      .then((nextOrg) => {
        if (current) {
          setLoaded({ error: null, id, org: nextOrg });
          setCurrentOrgId(nextOrg.id);
        }
      })
      .catch((caught) => {
        if (current) {
          setLoaded({ error: asMessage(caught), id, org: null });
        }
      });
    return () => {
      current = false;
    };
  }, [api, enabled, id, setCurrentOrgId]);

  const active = Boolean(enabled && id);
  const result = active && loaded?.id === id ? loaded : null;
  return {
    error: result?.error ?? null,
    isLoading: active && result === null,
    org: result?.org ?? null,
  };
}

function Notice({ error, success }: { error?: string | null; success?: string | null }) {
  if (error) {
    return <Alert variant="error">{error}</Alert>;
  }
  if (success) {
    return <Alert variant="success">{success}</Alert>;
  }
  return null;
}

function EmptyRow({ children, colSpan }: { children: ReactNode; colSpan: number }) {
  return (
    <TableRow>
      <TableCell colSpan={colSpan}>{children}</TableCell>
    </TableRow>
  );
}

const REDIRECT_BASE_ORIGIN = "https://ankh.invalid";

function isSafeRelativeRedirect(candidate: string, loginPath: string) {
  if (!candidate.startsWith("/") || candidate.startsWith("//") || candidate.startsWith("/\\")) {
    return false;
  }
  try {
    const parsed = new URL(candidate, REDIRECT_BASE_ORIGIN);
    return parsed.origin === REDIRECT_BASE_ORIGIN && parsed.pathname !== loginPath;
  } catch {
    return false;
  }
}

/**
 * Whether the server, not the single-page app, answers `path`. A redirect to
 * such a path, such as the device authorization of a desktop sign-in
 * (`/api/v1/device/authorize`), needs a full page load: a client route would
 * show the app's own page instead.
 */
function isServerPath(path: string) {
  return path.startsWith("/api/");
}

/** Load a server path in place of the current page. */
function ServerRedirect({ to }: { to: string }) {
  useEffect(() => {
    window.location.assign(to);
  }, [to]);
  return null;
}

function resolveSafeRedirect(candidate: unknown, fallback: string, loginPath: string) {
  if (typeof candidate === "string" && isSafeRelativeRedirect(candidate, loginPath)) {
    return candidate;
  }
  return fallback;
}

function defaultResolveRedirect(fallback: string, loginPath: string) {
  return (state: unknown) => {
    if (state && typeof state === "object" && "from" in state) {
      return resolveSafeRedirect((state as { from?: unknown }).from, fallback, loginPath);
    }
    return fallback;
  };
}

function defaultFormatDate(value: string) {
  return new Date(value).toLocaleString();
}
