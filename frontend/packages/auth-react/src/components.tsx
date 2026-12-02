import type { DeviceSessionInfo, InviteInfo, MemberInfo, OrgInfo } from "@ankh/types";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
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

import { type AnkhApi, asMessage } from "./api";
import { useOptionalAuth } from "./auth-context";
import { useAnkhApi, useAuth, useCurrentOrg } from "./context";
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
  /** Namespace names that the product reserves beyond Ankh's shared list. */
  reservedNames?: readonly string[];
}

export interface VerificationBannerProps {
  className?: string;
  notify?: Notify;
}

const verificationRequests = new WeakMap<AnkhApi, Map<string, Promise<"success" | "error">>>();

function getVerificationRequests(api: AnkhApi) {
  let requests = verificationRequests.get(api);
  if (!requests) {
    requests = new Map<string, Promise<"success" | "error">>();
    verificationRequests.set(api, requests);
  }
  return requests;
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
  resolveRedirect = defaultResolveRedirect(dashboardPath, loginPath),
  signupPath = "/signup",
}: SharedPageProps) {
  const { login, user } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  const destination = resolveSafeRedirect(
    searchParams.get("redirect"),
    resolveRedirect(location.state),
    loginPath,
  );

  if (user) {
    return isServerPath(destination) ? (
      <ServerRedirect to={destination} />
    ) : (
      <Navigate replace to={destination} />
    );
  }

  return frame({
    title: "Sign in",
    description: "Use your email or username to continue.",
    children: (
      <>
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
            try {
              await login(email, password);
              if (isServerPath(destination)) {
                window.location.assign(destination);
              } else {
                navigate(destination);
              }
            } catch (caught) {
              setError(asMessage(caught));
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
          <Button id="login-submit" type="submit">
            Log in
          </Button>
          <nav className="ankh-auth-links">
            <Link to={signupPath}>Need an account?</Link>
            <Link to={forgotPasswordPath}>Forgot password?</Link>
          </nav>
        </form>
      </>
    ),
  });
}

export function SignupPage({
  dashboardPath = "/dashboard",
  frame = DefaultFrame,
  loginPath = "/login",
  reservedNames = [],
}: SignupPageProps) {
  const api = useAnkhApi();
  const { signup, user } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [waitlistEnabled, setWaitlistEnabled] = useState(false);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [waitlistedEmail, setWaitlistedEmail] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    void api.auth
      .getWaitlistStatus()
      .then((enabled) => {
        if (current) {
          setWaitlistEnabled(enabled);
        }
      })
      .catch(() => {
        if (current) {
          setWaitlistEnabled(false);
        }
      });
    return () => {
      current = false;
    };
  }, [api]);

  if (waitlistedEmail) {
    return frame({
      title: "Check your email",
      children: <WaitlistConfirmEmail email={waitlistedEmail} />,
    });
  }

  if (user) {
    return <Navigate replace to={dashboardPath} />;
  }

  const inviteToken = searchParams.get("invite");
  const orgInviteToken = searchParams.get("org_invite");

  return frame({
    title: "Create account",
    children: (
      <>
        {waitlistEnabled && !inviteToken ? (
          <Alert>
            Signups are waitlisted right now. Create an account and confirm your email to join the
            waitlist. We'll email you when your spot is ready.
          </Alert>
        ) : null}
        <Notice error={error} />
        <form
          className="ankh-form"
          noValidate
          onSubmit={async (event) => {
            event.preventDefault();
            const emailError = validateEmail(email);
            const usernameError = validateUsername(username, reservedNames);
            const passwordError = validatePassword(password);
            if (emailError || usernameError || passwordError) {
              setError(emailError ?? usernameError ?? passwordError);
              return;
            }
            if (password !== confirmPassword) {
              setError("Passwords do not match");
              return;
            }
            setError(null);
            try {
              const nextUser = await signup(
                normalizeName(username),
                email.trim().toLowerCase(),
                password,
                inviteToken,
                orgInviteToken,
              );
              if (nextUser.waitlisted && !nextUser.email_verified) {
                setWaitlistedEmail(nextUser.email);
                return;
              }
              navigate(dashboardPath);
            } catch (caught) {
              setError(asMessage(caught));
            }
          }}
        >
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
              <FieldDescription>Use at least 8 characters.</FieldDescription>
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
          </FieldGroup>
          <Button id="signup-submit" type="submit">
            Sign up
          </Button>
          <nav className="ankh-auth-links">
            <Link to={loginPath}>Already have an account?</Link>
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
  const { clearAuthState } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") ?? "";
  const [tokenState, setTokenState] = useState<"checking" | "valid" | "invalid">("checking");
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
      .catch(() => {
        if (current) {
          setTokenState("invalid");
        }
      });
    return () => {
      current = false;
    };
  }, [api, token]);

  return frame({
    title: "Reset password",
    children:
      tokenState === "checking" ? (
        <Alert>
          <Spinner /> Checking reset link...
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
  className?: string;
  /** Address that the verification mail went to. */
  email: string;
  notify?: Notify;
}

/**
 * Tell a waitlisted account that is not verified to confirm its email address,
 * after which it is on the waitlist, and offer a resend of the mail.
 */
export function WaitlistConfirmEmail({ className, email, notify }: WaitlistConfirmEmailProps) {
  return (
    <div className={className} id="waitlist-confirm-email">
      <p>
        We sent a confirmation link to <strong>{email}</strong>. Check your email and confirm your
        address. Your account is then on the waitlist, and we'll email you when it's ready.
      </p>
      <VerificationBanner notify={notify} />
    </div>
  );
}

export function VerifyEmailPage({
  dashboardPath = "/dashboard",
  frame = DefaultFrame,
}: SharedPageProps) {
  const api = useAnkhApi();
  const auth = useOptionalAuth();
  const refreshAuth = auth?.refresh;
  const [searchParams] = useSearchParams();
  const [status, setStatus] = useState<"idle" | "success" | "error">("idle");
  const token = searchParams.get("token");

  useEffect(() => {
    if (!token) {
      setStatus("error");
      return;
    }
    let current = true;
    setStatus("idle");
    const requests = getVerificationRequests(api);
    let request = requests.get(token);
    if (!request) {
      const created: Promise<"success" | "error"> = api.auth
        .verifyEmail(token)
        .then(async () => {
          try {
            await refreshAuth?.();
          } catch {
            // Verification already succeeded; leave auth refresh errors non-fatal.
          }
          return "success" as const;
        })
        .catch(() => {
          if (requests.get(token) === created) {
            requests.delete(token);
          }
          return "error" as const;
        });
      requests.set(token, created);
      request = created;
    }
    void request.then((nextStatus) => {
      if (current) {
        setStatus(nextStatus);
      }
    });
    return () => {
      current = false;
    };
  }, [api, refreshAuth, token]);

  return frame({
    title: "Verify email",
    children: (
      <>
        {status === "success" ? (
          <>
            <Alert variant="success">Your email has been verified.</Alert>
            {auth?.user?.waitlisted ? (
              <Alert id="verify-email-waitlisted">
                You're on the waitlist. We'll email you when your account is ready.
              </Alert>
            ) : null}
          </>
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

export function VerificationBanner({ className, notify }: VerificationBannerProps) {
  const api = useAnkhApi();
  const [error, setError] = useState<string | null>(null);

  return (
    <Alert className={className}>
      <span>Your email is not verified yet.</span>
      <Button
        id="resend-verification-button"
        onClick={async () => {
          try {
            await api.auth.resendVerification();
            setError(null);
            notify?.("Verification email sent.", "success");
          } catch (caught) {
            const message = asMessage(caught);
            setError(message);
            notify?.(message, "error");
          }
        }}
        size="sm"
        variant="ghost"
      >
        Resend verification email
      </Button>
      {error ? <span>{error}</span> : null}
    </Alert>
  );
}

export function AcceptOrgInvitePage({
  frame = DefaultFrame,
  loginPath = "/login",
  signupPath = "/signup",
}: SharedPageProps) {
  const api = useAnkhApi();
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") ?? "";
  const [details, setDetails] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetails(null);
    if (!token) {
      setError("This invite link is invalid or expired.");
      return;
    }
    let current = true;
    setError(null);
    void api.orgs
      .getOrgInviteDetails(token)
      .then((invite) => {
        if (current) {
          setDetails(invite.org_display_name ?? invite.org_name);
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
  }, [api, token]);

  return frame({
    title: "Organization invite",
    children: (
      <>
        {details ? <p>You were invited to join {details}.</p> : null}
        <Notice error={error} />
        {!token ? null : !user ? (
          <nav className="ankh-auth-links">
            <Link
              to={`${loginPath}?redirect=${encodeURIComponent(`/accept-org-invite?token=${token}`)}`}
            >
              Log in
            </Link>
            <Link to={`${signupPath}?org_invite=${encodeURIComponent(token)}`}>Create account</Link>
          </nav>
        ) : (
          <Button
            id="accept-org-invite"
            onClick={async () => {
              setError(null);
              try {
                const org = await api.orgs.acceptOrgInvite(token);
                navigate(`/orgs/${org.id}`);
              } catch (caught) {
                setError(asMessage(caught));
              }
            }}
          >
            Accept invite
          </Button>
        )}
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
  const [sessions, setSessions] = useState<DeviceSessionInfo[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    void api.deviceSessions
      .listDeviceSessions()
      .then((nextSessions) => {
        if (current) {
          setSessions(nextSessions);
          setError(null);
        }
      })
      .catch((caught) => {
        if (current) {
          setSessions([]);
          setError(asMessage(caught));
        }
      });
    return () => {
      current = false;
    };
  }, [api]);

  return (
    <Card className={className}>
      <CardContent>
        <Notice error={error} />
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Device</TableHead>
              <TableHead>Platform</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last used</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {sessions.length === 0 ? (
              <EmptyRow colSpan={5}>{emptyMessage}</EmptyRow>
            ) : (
              sessions.map((session) => (
                <TableRow key={session.id}>
                  <TableCell>{session.device_name}</TableCell>
                  <TableCell>{session.platform}</TableCell>
                  <TableCell>{session.status}</TableCell>
                  <TableCell>{formatDate(session.last_used_at)}</TableCell>
                  <TableCell>
                    <Button
                      onClick={async () => {
                        try {
                          await api.deviceSessions.revokeDeviceSession(session.id);
                          setSessions((current) =>
                            current.filter((item) => item.id !== session.id),
                          );
                          setError(null);
                          notify?.(`Revoked ${session.device_name}.`, "success");
                        } catch (caught) {
                          const message = asMessage(caught);
                          setError(message);
                          notify?.(message, "error");
                        }
                      }}
                      variant="destructive"
                    >
                      Revoke
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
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
