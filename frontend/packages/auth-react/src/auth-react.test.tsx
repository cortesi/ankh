import "@testing-library/jest-dom/vitest";

import { ApiError, createAnkhApi, createJsonRequest, type AnkhApi } from "./api";
import type { DeviceSessionInfo, InviteInfo, MemberInfo, OrgInfo, UserInfo } from "@ankh/types";
import React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Link, MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  AcceptOrgInvitePage,
  DeviceSessionsPanel,
  ForgotPasswordPage,
  LoginPage,
  NewOrgForm,
  OrgMembersPanel,
  ResetPasswordPage,
  SignupPage,
  VerificationBanner,
  VerifyEmailPage,
  useOrg,
} from "./components";
import {
  AnkhApiProvider,
  AuthProvider,
  CurrentOrgProvider,
  Protected,
  useAnkhApi,
  useAuth,
  useCurrentOrg,
} from "./context";
import {
  ORG_DISPLAY_NAME_MAX_LENGTH,
  validateEmail,
  validateOrgDisplayName,
  validateOrgName,
  validatePassword,
  validateUsername,
} from "./validation";

const VERIFIED = { next_step: null, matched_session: true };
const USER: UserInfo = {
  id: "alice",
  username: "alice",
  email: "alice@example.com",
  state: "active",
};

const ORG: OrgInfo = {
  id: "org-1",
  name: "test-org",
  display_name: "Test Org",
  role: "owner",
  is_personal: false,
};

const PERSONAL_ORG: OrgInfo = {
  id: "personal-org",
  name: "alice",
  display_name: "Alice",
  role: "owner",
  is_personal: true,
};

interface ApiOverrides {
  auth?: Partial<AnkhApi["auth"]>;
  orgs?: Partial<AnkhApi["orgs"]>;
  deviceSessions?: Partial<AnkhApi["deviceSessions"]>;
}

function createMockApi(overrides: ApiOverrides = {}): AnkhApi {
  const api: AnkhApi = {
    ...createAnkhApi(),
    emailTopics: { list: vi.fn(), update: vi.fn() },
    auth: {
      signup: vi.fn(async () => USER),
      login: vi.fn(async () => USER),
      logout: vi.fn(async () => undefined),
      getCurrentUser: vi.fn(async () => ({ user: null })),
      getWaitlistStatus: vi.fn(async () => ({ waitlist_enabled: false, question: null })),
      verifyEmail: vi.fn(async () => VERIFIED),
      verificationStatus: vi.fn(async () => ({ state: "unknown", resend_after_seconds: 0 })),
      resendVerification: vi.fn(async () => undefined),
      requestPasswordReset: vi.fn(async () => undefined),
      validateResetToken: vi.fn(async () => true),
      resetPassword: vi.fn(async () => undefined),
    },
    orgs: {
      listOrgs: vi.fn(async () => [ORG]),
      createOrg: vi.fn(async () => ORG),
      getOrg: vi.fn(async () => ORG),
      getMyMembership: vi.fn(async () => ({
        user_id: "user-1",
        username: USER.username,
        role: "owner",
      })),
      leaveOrg: vi.fn(async () => undefined),
      listOrgMembers: vi.fn(async () => []),
      removeOrgMember: vi.fn(async () => undefined),
      listOrgInvites: vi.fn(async () => []),
      inviteToOrg: vi.fn(async (_orgId, inviteEmail) => ({
        id: "invite-2",
        email: inviteEmail,
        created_at: "2026-01-01T00:00:00Z",
        expires_at: "2026-01-02T00:00:00Z",
      })),
      cancelInvite: vi.fn(async () => undefined),
      beginOrgInvite: vi.fn(async (token) => ({ request: token })),
      getOrgInviteDetails: vi.fn(async () => ({
        org_name: ORG.name,
        org_display_name: ORG.display_name,
        invite_email: "invitee@example.com",
      })),
      acceptOrgInvite: vi.fn(async () => ORG),
    },
    deviceSessions: {
      listDeviceSessions: vi.fn(async () => []),
      revokeDeviceSession: vi.fn(async () => undefined),
    },
  };

  return {
    ...api,
    auth: { ...api.auth, ...overrides.auth },
    orgs: { ...api.orgs, ...overrides.orgs },
    deviceSessions: { ...api.deviceSessions, ...overrides.deviceSessions },
  };
}

function renderWithAuth(children: React.ReactNode, api = createMockApi(), initialEntry = "/") {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <AuthProvider api={api}>{children}</AuthProvider>
    </MemoryRouter>,
  );
}

function AuthProbe() {
  const { login, user } = useAuth();
  return (
    <button onClick={() => void login("alice@example.com", "password123")} type="button">
      {user ? user.email : "signed-out"}
    </button>
  );
}

function CurrentOrgProbe({ switchTo = PERSONAL_ORG.id }: { switchTo?: string }) {
  const { currentOrg, orgs, setCurrentOrgId } = useCurrentOrg();
  return (
    <button onClick={() => setCurrentOrgId(switchTo)} type="button">
      {currentOrg?.name ?? "loading"}:{orgs.length}
    </button>
  );
}

function UserProbe() {
  const { user } = useAuth();
  return <p>{user?.email ?? "signed-out"}</p>;
}

describe("@ankh/auth-react", () => {
  afterEach(() => {
    cleanup();
  });

  it("keeps the default AnkhApi instance stable across parent re-renders", () => {
    const seen: AnkhApi[] = [];
    function ApiProbe() {
      seen.push(useAnkhApi());
      return null;
    }

    const { rerender } = render(
      <AnkhApiProvider>
        <ApiProbe />
      </AnkhApiProvider>,
    );
    rerender(
      <AnkhApiProvider>
        <ApiProbe />
      </AnkhApiProvider>,
    );

    expect(seen).toHaveLength(2);
    expect(seen[0]).toBe(seen[1]);
  });

  it("hydrates auth state and updates after login", async () => {
    const api = createMockApi();
    renderWithAuth(<AuthProbe />, api);

    expect(await screen.findByText("signed-out")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button"));
    expect(await screen.findByText(USER.email)).toBeInTheDocument();
    expect(api.auth.login).toHaveBeenCalledWith({
      email: "alice@example.com",
      password: "password123",
    });
  });

  it("validates shared auth and org inputs", () => {
    expect(validateEmail("")).toBe("Email is required");
    expect(validateEmail("   ")).toBe("Email is required");
    expect(validateEmail("bad")).toBe("Invalid email address");
    expect(validateEmail("a@b")).toBe("Invalid email address");
    expect(validateEmail("a@.b")).toBe("Invalid email address");
    expect(validateEmail("a@b.")).toBe("Invalid email address");
    expect(validateEmail("a@b..c")).toBe("Invalid email address");
    expect(validateEmail("a@b@c.com")).toBe("Invalid email address");
    expect(validateEmail("a b@example.com")).toBe("Invalid email address");
    expect(validateEmail("a@ex ample.com")).toBe("Invalid email address");
    expect(validateEmail("  Alice+tag@Sub.Example.COM  ")).toBeNull();

    expect(validatePassword("short")).toBe("Password too short");
    expect(validateOrgName("api")).toBe("This name is reserved");
    expect(validateOrgName("control")).toBeNull();
    expect(validateOrgName("control", ["control"])).toBe("This name is reserved");
    expect(validateOrgName("control", [" Control "])).toBe("This name is reserved");
    expect(validateUsername("control", ["control"])).toBe("This username is reserved");
    expect(validateUsername("control", [" CONTROL "])).toBe("This username is reserved");
    expect(validateOrgName("valid-org")).toBeNull();

    expect(validateOrgDisplayName("")).toBeNull();
    expect(validateOrgDisplayName("   ")).toBeNull();
    expect(validateOrgDisplayName("a".repeat(ORG_DISPLAY_NAME_MAX_LENGTH))).toBeNull();
    expect(validateOrgDisplayName(`  ${"a".repeat(ORG_DISPLAY_NAME_MAX_LENGTH)}  `)).toBeNull();
    expect(validateOrgDisplayName("😀".repeat(ORG_DISPLAY_NAME_MAX_LENGTH))).toBeNull();
    expect(validateOrgDisplayName("a".repeat(ORG_DISPLAY_NAME_MAX_LENGTH + 1))).toBe(
      `Display name must be at most ${ORG_DISPLAY_NAME_MAX_LENGTH} characters`,
    );
  });

  it("redirects protected routes when signed out", async () => {
    renderWithAuth(
      <Routes>
        <Route
          element={
            <Protected>
              <p>Secret</p>
            </Protected>
          }
          path="/secret"
        />
        <Route element={<p>Login route</p>} path="/login" />
      </Routes>,
      createMockApi(),
      "/secret",
    );

    expect(await screen.findByText("Login route")).toBeInTheDocument();
  });

  it("selects the route organization and allows switching organizations", async () => {
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        listOrgs: vi.fn(async () => [PERSONAL_ORG, ORG]),
      },
    });

    render(
      <MemoryRouter>
        <AuthProvider api={api}>
          <CurrentOrgProvider routeOrgId={ORG.id} storageKey={null}>
            <CurrentOrgProbe />
          </CurrentOrgProvider>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByRole("button", { name: "test-org:2" })).toBeInTheDocument();

    cleanup();
    render(
      <MemoryRouter>
        <AuthProvider api={api}>
          <CurrentOrgProvider storageKey={null}>
            <CurrentOrgProbe switchTo={ORG.id} />
          </CurrentOrgProvider>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByRole("button", { name: "alice:2" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button"));
    expect(await screen.findByRole("button", { name: "test-org:2" })).toBeInTheDocument();
  });

  it("does not re-fetch organizations when selecting or switching the current org", async () => {
    const listOrgs = vi.fn(async () => [PERSONAL_ORG, ORG]);
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        listOrgs,
      },
    });

    render(
      <MemoryRouter>
        <AuthProvider api={api}>
          <CurrentOrgProvider storageKey={null}>
            <CurrentOrgProbe switchTo={ORG.id} />
          </CurrentOrgProvider>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByRole("button", { name: "alice:2" })).toBeInTheDocument();
    expect(listOrgs).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button"));
    expect(await screen.findByRole("button", { name: "test-org:2" })).toBeInTheDocument();
    expect(listOrgs).toHaveBeenCalledTimes(1);
  });

  it("preserves stored currentOrgId while auth is hydrating and clears it when signed out", async () => {
    const storageKey = "ankh.test.current-org-id";
    window.localStorage.setItem(storageKey, ORG.id);
    try {
      const api = createMockApi({
        auth: {
          getCurrentUser: vi.fn(async () => ({ user: USER })),
        },
        orgs: {
          listOrgs: vi.fn(async () => [PERSONAL_ORG, ORG]),
        },
      });

      render(
        <MemoryRouter>
          <AuthProvider api={api}>
            <CurrentOrgProvider storageKey={storageKey}>
              <CurrentOrgProbe />
            </CurrentOrgProvider>
          </AuthProvider>
        </MemoryRouter>,
      );

      expect(await screen.findByRole("button", { name: "test-org:2" })).toBeInTheDocument();
      expect(window.localStorage.getItem(storageKey)).toBe(ORG.id);

      cleanup();
      const signedOutApi = createMockApi({
        auth: {
          getCurrentUser: vi.fn(async () => ({ user: null })),
        },
      });
      render(
        <MemoryRouter>
          <AuthProvider api={signedOutApi}>
            <CurrentOrgProvider storageKey={storageKey}>
              <CurrentOrgProbe />
            </CurrentOrgProvider>
          </AuthProvider>
        </MemoryRouter>,
      );

      await waitFor(() => expect(window.localStorage.getItem(storageKey)).toBeNull());
    } finally {
      window.localStorage.removeItem(storageKey);
    }
  });

  it("submits login page through a custom frame slot", async () => {
    const api = createMockApi();
    renderWithAuth(
      <Routes>
        <Route
          element={
            <LoginPage
              dashboardPath="/app"
              frame={({ children, title }) => (
                <main>
                  <h1>{title}</h1>
                  {children}
                </main>
              )}
            />
          }
          path="/login"
        />
        <Route element={<p>App route</p>} path="/app" />
      </Routes>,
      api,
      "/login",
    );

    await screen.findByRole("heading", { name: "Sign in" });
    fireEvent.change(screen.getByLabelText("Email or Username"), {
      target: { value: "alice@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "password123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));

    expect(await screen.findByText("App route")).toBeInTheDocument();
  });

  it("follows safe relative ?redirect= targets and rejects unsafe or empty redirects", async () => {
    function LocationProbe() {
      const location = useLocation();
      return <p data-testid="location">{`${location.pathname}${location.search}`}</p>;
    }

    async function submitLoginAt(
      entry: string | { pathname: string; search?: string; state?: unknown },
    ) {
      cleanup();
      const api = createMockApi();
      render(
        <MemoryRouter initialEntries={[entry]}>
          <AuthProvider api={api}>
            <Routes>
              <Route element={<LoginPage dashboardPath="/app" />} path="/login" />
              <Route element={<LocationProbe />} path="*" />
            </Routes>
          </AuthProvider>
        </MemoryRouter>,
      );
      await screen.findByRole("heading", { name: "Sign in" });
      fireEvent.change(screen.getByLabelText("Email or Username"), {
        target: { value: "alice@example.com" },
      });
      fireEvent.change(screen.getByLabelText("Password"), {
        target: { value: "password123" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Log in" }));
      return (await screen.findByTestId("location")).textContent;
    }

    expect(
      await submitLoginAt(`/login?redirect=${encodeURIComponent("/orgs/123?tab=members")}`),
    ).toBe("/orgs/123?tab=members");

    for (const unsafe of [
      "https://evil.com",
      "//evil.com",
      "/\\evil.com",
      "/\t/evil.com",
      "",
      "/login",
      "/login?next=/app",
    ]) {
      expect(await submitLoginAt(`/login?redirect=${encodeURIComponent(unsafe)}`)).toBe("/app");
    }

    expect(
      await submitLoginAt({
        pathname: "/login",
        search: "?redirect=https%3A%2F%2Fevil.com",
        state: { from: "/settings" },
      }),
    ).toBe("/settings");

    expect(
      await submitLoginAt({
        pathname: "/login",
        state: { from: "//evil.com" },
      }),
    ).toBe("/app");
  });

  it("loads a server redirect as a full page, after a login and when already signed in", async () => {
    const assign = vi.fn();
    const original = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...original, assign },
    });
    try {
      const target = "/api/v1/device/authorize?code_challenge=abc&state=s&redirect_port=4000";
      const entry = `/login?redirect=${encodeURIComponent(target)}`;

      cleanup();
      render(
        <MemoryRouter initialEntries={[entry]}>
          <AuthProvider api={createMockApi()}>
            <Routes>
              <Route element={<LoginPage dashboardPath="/app" />} path="/login" />
            </Routes>
          </AuthProvider>
        </MemoryRouter>,
      );
      await screen.findByRole("heading", { name: "Sign in" });
      fireEvent.change(screen.getByLabelText("Email or Username"), {
        target: { value: "alice@example.com" },
      });
      fireEvent.change(screen.getByLabelText("Password"), {
        target: { value: "password123" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Log in" }));
      await waitFor(() => expect(assign).toHaveBeenCalledWith(target));

      assign.mockClear();
      cleanup();
      render(
        <MemoryRouter initialEntries={[entry]}>
          <AuthProvider
            api={createMockApi({
              auth: { getCurrentUser: vi.fn(async () => ({ user: USER })) },
            })}
          >
            <Routes>
              <Route element={<LoginPage dashboardPath="/app" />} path="/login" />
            </Routes>
          </AuthProvider>
        </MemoryRouter>,
      );
      await waitFor(() => expect(assign).toHaveBeenCalledWith(target));
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: original });
    }
  });

  it("clears cached auth state after resetting a password", async () => {
    const resetPassword = vi.fn(async () => undefined);
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
        resetPassword,
      },
    });
    renderWithAuth(
      <Routes>
        <Route
          element={
            <>
              <UserProbe />
              <ResetPasswordPage />
            </>
          }
          path="/reset-password"
        />
        <Route element={<LoginPage dashboardPath="/app" />} path="/login" />
        <Route element={<p>App route</p>} path="/app" />
      </Routes>,
      api,
      "/reset-password?token=reset-token",
    );

    expect(await screen.findByText(USER.email)).toBeInTheDocument();
    fireEvent.change(await screen.findByLabelText("New password"), {
      target: { value: "a new long password" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "a new long password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save new password" }));

    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.queryByText("App route")).not.toBeInTheDocument();
    expect(resetPassword).toHaveBeenCalledWith("reset-token", "a new long password");
  });

  it("resets token validation state and ignores stale responses when reset token changes", async () => {
    let resolveStale!: (valid: boolean) => void;
    const stalePromise = new Promise<boolean>((resolve) => {
      resolveStale = resolve;
    });
    let resolveFresh!: (valid: boolean) => void;
    const freshPromise = new Promise<boolean>((resolve) => {
      resolveFresh = resolve;
    });

    const api = createMockApi({
      auth: {
        validateResetToken: vi.fn((token: string) => {
          if (token === "stale-token") {
            return stalePromise;
          }
          if (token === "fresh-token") {
            return freshPromise;
          }
          return Promise.resolve(false);
        }),
      },
    });

    renderWithAuth(
      <Routes>
        <Route
          element={
            <>
              <Link to="/reset-password?token=stale-token">Use stale</Link>
              <Link to="/reset-password?token=fresh-token">Use fresh</Link>
              <ResetPasswordPage />
            </>
          }
          path="/reset-password"
        />
      </Routes>,
      api,
      "/reset-password",
    );

    expect(await screen.findByText("This reset link is invalid or expired.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Use stale" }));
    expect(await screen.findByText("Checking reset link...")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Use fresh" }));
    expect(await screen.findByText("Checking reset link...")).toBeInTheDocument();

    resolveFresh(true);
    expect(await screen.findByLabelText("New password")).toBeInTheDocument();

    resolveStale(false);
    await stalePromise;
    await waitFor(() => expect(screen.getByLabelText("New password")).toBeInTheDocument());
    expect(screen.queryByText("This reset link is invalid or expired.")).not.toBeInTheDocument();
  });

  it("mounts an Ankh-only auth, org, and device harness", async () => {
    const member: MemberInfo = {
      user_id: "user-2",
      username: "bob",
      email: "bob@example.com",
      role: "member",
    };
    const session: DeviceSessionInfo = {
      id: "device-1",
      device_name: "Desktop",
      platform: "macos",
      status: "active",
      created_at: "2026-01-01T00:00:00Z",
      last_used_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const api = createMockApi({
      orgs: {
        listOrgMembers: vi.fn(async () => [member]),
      },
      deviceSessions: {
        listDeviceSessions: vi.fn(async () => [session]),
      },
    });

    render(
      <MemoryRouter initialEntries={["/login"]}>
        <AuthProvider api={api}>
          <CurrentOrgProvider routeOrgId={ORG.id} storageKey={null}>
            <Routes>
              <Route
                element={
                  <LoginPage
                    dashboardPath={`/orgs/${ORG.id}/members`}
                    frame={({ children, title }) => (
                      <main>
                        <p>Ankh harness</p>
                        <h1>{title}</h1>
                        {children}
                      </main>
                    )}
                  />
                }
                path="/login"
              />
              <Route
                element={
                  <Protected>
                    <main>
                      <OrgMembersPanel canManage orgId={ORG.id} />
                      <Link to="/devices">Devices</Link>
                    </main>
                  </Protected>
                }
                path="/orgs/:id/members"
              />
              <Route
                element={
                  <Protected>
                    <DeviceSessionsPanel />
                  </Protected>
                }
                path="/devices"
              />
            </Routes>
          </CurrentOrgProvider>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByText("Ankh harness")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Email or Username"), {
      target: { value: "alice@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "password123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));

    expect(await screen.findByText("bob")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "Devices" }));
    expect(await screen.findByText("Desktop")).toBeInTheDocument();
  });

  it("accepts organization invites for authenticated users", async () => {
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
    });
    renderWithAuth(
      <Routes>
        <Route element={<AcceptOrgInvitePage />} path="/accept-org-invite" />
        <Route element={<p>Org route</p>} path="/orgs/:id" />
      </Routes>,
      api,
      "/accept-org-invite?token=invite-token",
    );

    expect(await screen.findByText("You were invited to join Test Org.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Accept invite" }));
    expect(await screen.findByText("Org route")).toBeInTheDocument();
    expect(api.orgs.acceptOrgInvite).toHaveBeenCalledWith("invite-token", USER.id);
  });

  it("deduplicates email verification requests", async () => {
    const verifyEmail = vi.fn(async () => VERIFIED);
    const api = createMockApi({
      auth: {
        verifyEmail,
      },
    });

    renderWithAuth(
      <React.StrictMode>
        <Routes>
          <Route element={<VerifyEmailPage />} path="/verify-email" />
        </Routes>
      </React.StrictMode>,
      api,
      "/verify-email?token=verify-token",
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(verifyEmail).toHaveBeenCalledTimes(1);
  });

  it("ignores stale email verification responses when the token changes", async () => {
    let rejectStale!: (reason?: unknown) => void;
    const stalePromise = new Promise<typeof VERIFIED>((_resolve, reject) => {
      rejectStale = reject;
    });
    const api = createMockApi({
      auth: {
        verifyEmail: vi.fn(({ token }: { token: string }) =>
          token === "stale-verify-token" ? stalePromise : Promise.resolve(VERIFIED),
        ),
      },
    });

    renderWithAuth(
      <Routes>
        <Route
          element={
            <>
              <Link to="/verify-email?token=fresh-verify-token">Switch verify</Link>
              <VerifyEmailPage />
            </>
          }
          path="/verify-email"
        />
      </Routes>,
      api,
      "/verify-email?token=stale-verify-token",
    );

    fireEvent.click(screen.getByRole("link", { name: "Switch verify" }));
    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();

    rejectStale(new Error("expired"));
    await stalePromise.catch(() => undefined);
    await waitFor(() =>
      expect(screen.getByText("Your email has been verified.")).toBeInTheDocument(),
    );
    expect(
      screen.queryByText("This verification link is invalid or expired."),
    ).not.toBeInTheDocument();
  });

  it("refreshes auth state after verifying email so verified status updates", async () => {
    let verified = false;
    const getCurrentUser = vi.fn(async () => ({
      user: { ...USER, state: verified ? "active" : "unverified" },
    }));
    const verifyEmail = vi.fn(async () => {
      verified = true;
      return VERIFIED;
    });
    const api = createMockApi({
      auth: {
        getCurrentUser,
        verifyEmail,
      },
    });

    function DashboardProbe() {
      const { user } = useAuth();
      return <p>{user?.state === "active" ? "verified" : "unverified"}</p>;
    }

    renderWithAuth(
      <Routes>
        <Route element={<VerifyEmailPage dashboardPath="/dashboard" />} path="/verify-email" />
        <Route element={<DashboardProbe />} path="/dashboard" />
      </Routes>,
      api,
      "/verify-email?token=refresh-verify-token",
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(verifyEmail).toHaveBeenCalledTimes(1);
    expect(getCurrentUser).toHaveBeenCalledTimes(2);

    fireEvent.click(screen.getByRole("link", { name: "Return to dashboard" }));
    expect(await screen.findByText("verified")).toBeInTheDocument();
  });

  it("tells a waitlisted account that it is on the waitlist after verification", async () => {
    let verified = false;
    const getCurrentUser = vi.fn(async () => ({
      user: { ...USER, state: verified ? "verified_waitlisted" : "unverified_waitlisted" },
    }));
    const verifyEmail = vi.fn(async () => {
      verified = true;
      return VERIFIED;
    });
    const api = createMockApi({ auth: { getCurrentUser, verifyEmail } });

    renderWithAuth(
      <Routes>
        <Route element={<VerifyEmailPage />} path="/verify-email" />
      </Routes>,
      api,
      "/verify-email?token=waitlisted-verify-token",
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(
      await screen.findByText(
        "You're on the waitlist. We'll email you when your account is ready.",
      ),
    ).toBeInTheDocument();
  });

  it("verifies email without AuthProvider when mounted under AnkhApiProvider", async () => {
    const verifyEmail = vi.fn(async () => VERIFIED);
    const api = createMockApi({
      auth: {
        verifyEmail,
      },
    });

    render(
      <MemoryRouter initialEntries={["/verify-email?token=standalone-token"]}>
        <AnkhApiProvider api={api}>
          <Routes>
            <Route element={<VerifyEmailPage />} path="/verify-email" />
          </Routes>
        </AnkhApiProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(verifyEmail).toHaveBeenCalledTimes(1);
  });

  it("scopes verification deduplication per api instance and retries after errors", async () => {
    let attempts = 0;
    const verifyEmail1 = vi.fn(async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error("Temporary network error");
      }
      return VERIFIED;
    });
    const api1 = createMockApi({
      auth: {
        verifyEmail: verifyEmail1,
      },
    });

    renderWithAuth(
      <React.StrictMode>
        <Routes>
          <Route element={<VerifyEmailPage />} path="/verify-email" />
        </Routes>
      </React.StrictMode>,
      api1,
      "/verify-email?token=shared-token",
    );

    expect(
      await screen.findByText("This verification link is invalid or expired."),
    ).toBeInTheDocument();
    expect(verifyEmail1).toHaveBeenCalledTimes(1);

    cleanup();
    renderWithAuth(
      <Routes>
        <Route element={<VerifyEmailPage />} path="/verify-email" />
      </Routes>,
      api1,
      "/verify-email?token=shared-token",
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(verifyEmail1).toHaveBeenCalledTimes(2);

    cleanup();
    const verifyEmail2 = vi.fn(async () => VERIFIED);
    const api2 = createMockApi({
      auth: {
        verifyEmail: verifyEmail2,
      },
    });
    renderWithAuth(
      <Routes>
        <Route element={<VerifyEmailPage />} path="/verify-email" />
      </Routes>,
      api2,
      "/verify-email?token=shared-token",
    );

    expect(await screen.findByText("Your email has been verified.")).toBeInTheDocument();
    expect(verifyEmail2).toHaveBeenCalledTimes(1);
  });

  it("resends verification emails and notifies callers", async () => {
    const notify = vi.fn();
    const resendVerification = vi.fn(async () => undefined);
    const api = createMockApi({
      auth: {
        resendVerification,
      },
    });

    render(
      <AnkhApiProvider api={api}>
        <VerificationBanner notify={notify} />
      </AnkhApiProvider>,
    );

    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Resend verification email" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Resend verification email" }));

    await waitFor(() => expect(resendVerification).toHaveBeenCalledOnce());
    expect(notify).toHaveBeenCalledWith("Verification email requested.", "success");
  });

  it("loads, invites, removes, and cancels organization members", async () => {
    const member: MemberInfo = {
      user_id: "user-2",
      username: "bob",
      email: "bob@example.com",
      role: "member",
    };
    const invite: InviteInfo = {
      id: "invite-1",
      email: "pending@example.com",
      created_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const api = createMockApi({
      orgs: {
        listOrgMembers: vi.fn(async () => [member]),
        listOrgInvites: vi.fn(async () => [invite]),
      },
    });

    render(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage orgId={ORG.id} />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("bob")).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText("Email address"), {
      target: { value: "new@example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Invite" }));
    expect(await screen.findByText("new@example.com")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remove bob" }));
    await waitFor(() => expect(screen.queryByText("bob")).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Cancel invite for pending@example.com" }));
    await waitFor(() => expect(screen.queryByText("pending@example.com")).not.toBeInTheDocument());
  });

  it("lists and revokes device sessions", async () => {
    const session: DeviceSessionInfo = {
      id: "device-1",
      device_name: "Desktop",
      platform: "macos",
      status: "active",
      created_at: "2026-01-01T00:00:00Z",
      last_used_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const api = createMockApi({
      deviceSessions: {
        listDeviceSessions: vi.fn(async () => [session]),
      },
    });

    render(
      <AnkhApiProvider api={api}>
        <DeviceSessionsPanel />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("Desktop")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(screen.queryByText("Desktop")).not.toBeInTheDocument());
    expect(api.deviceSessions.revokeDeviceSession).toHaveBeenCalledWith("device-1", undefined);
  });

  it("surfaces errors when accepting an org invite fails", async () => {
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        acceptOrgInvite: vi.fn(async () => {
          throw new Error("Invite already accepted");
        }),
      },
    });
    renderWithAuth(
      <Routes>
        <Route element={<AcceptOrgInvitePage />} path="/accept-org-invite" />
        <Route element={<p>Org route</p>} path="/orgs/:id" />
      </Routes>,
      api,
      "/accept-org-invite?token=invite-token",
    );

    expect(await screen.findByText("You were invited to join Test Org.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Accept invite" }));

    expect(await screen.findByText("Invite already accepted")).toBeInTheDocument();
    expect(screen.queryByText("Org route")).not.toBeInTheDocument();
  });

  it("shows an error without an accept button when the invite token is missing", async () => {
    const getOrgInviteDetails = vi.fn();
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        getOrgInviteDetails,
      },
    });

    renderWithAuth(
      <Routes>
        <Route element={<AcceptOrgInvitePage />} path="/accept-org-invite" />
      </Routes>,
      api,
      "/accept-org-invite",
    );

    expect(await screen.findByText("This invite link is invalid or expired.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept invite" })).not.toBeInTheDocument();
    expect(getOrgInviteDetails).not.toHaveBeenCalled();
  });

  it("ignores stale invite detail responses and resets state when the token changes", async () => {
    let resolveStale!: (value: {
      org_name: string;
      org_display_name: string | null;
      invite_email: string;
    }) => void;
    const stalePromise = new Promise<{
      org_name: string;
      org_display_name: string | null;
      invite_email: string;
    }>((resolve) => {
      resolveStale = resolve;
    });

    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        getOrgInviteDetails: vi.fn((token: string) => {
          if (token === "stale-token") {
            return stalePromise;
          }
          return Promise.resolve({
            org_name: "fresh-org",
            org_display_name: "Fresh Org",
            invite_email: "invitee@example.com",
          });
        }),
      },
    });

    renderWithAuth(
      <Routes>
        <Route
          element={
            <>
              <Link to="/accept-org-invite?token=fresh-token">Switch invite</Link>
              <AcceptOrgInvitePage />
            </>
          }
          path="/accept-org-invite"
        />
      </Routes>,
      api,
      "/accept-org-invite?token=stale-token",
    );

    fireEvent.click(screen.getByRole("link", { name: "Switch invite" }));
    expect(await screen.findByText("You were invited to join Fresh Org.")).toBeInTheDocument();

    resolveStale({
      org_name: "stale-org",
      org_display_name: "Stale Org",
      invite_email: "invitee@example.com",
    });
    await stalePromise;
    await waitFor(() =>
      expect(screen.getByText("You were invited to join Fresh Org.")).toBeInTheDocument(),
    );
    expect(screen.queryByText("You were invited to join Stale Org.")).not.toBeInTheDocument();
  });

  it("surfaces errors when removing a member or cancelling an invite fails", async () => {
    const notify = vi.fn();
    const member: MemberInfo = {
      user_id: "user-2",
      username: "bob",
      email: "bob@example.com",
      role: "member",
    };
    const invite: InviteInfo = {
      id: "invite-1",
      email: "pending@example.com",
      created_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const api = createMockApi({
      orgs: {
        listOrgMembers: vi.fn(async () => [member]),
        listOrgInvites: vi.fn(async () => [invite]),
        removeOrgMember: vi.fn(async () => {
          throw new Error("Cannot remove member");
        }),
        cancelInvite: vi.fn(async () => {
          throw new Error("Cannot cancel invite");
        }),
      },
    });

    render(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage notify={notify} orgId={ORG.id} />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("bob")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove bob" }));
    expect(await screen.findByText("Cannot remove member")).toBeInTheDocument();
    expect(screen.getByText("bob")).toBeInTheDocument();
    expect(notify).toHaveBeenCalledWith("Cannot remove member", "error");

    fireEvent.click(screen.getByRole("button", { name: "Cancel invite for pending@example.com" }));
    expect(await screen.findByText("Cannot cancel invite")).toBeInTheDocument();
    expect(screen.getByText("pending@example.com")).toBeInTheDocument();
    expect(notify).toHaveBeenCalledWith("Cannot cancel invite", "error");
  });

  it("ignores stale responses and clears stale invites when OrgMembersPanel changes orgId", async () => {
    const member1: MemberInfo = {
      user_id: "user-1",
      username: "stale-user",
      email: "stale@example.com",
      role: "member",
    };
    const member2: MemberInfo = {
      user_id: "user-2",
      username: "fresh-user",
      email: "fresh@example.com",
      role: "member",
    };
    const invite2: InviteInfo = {
      id: "invite-2",
      email: "fresh-invite@example.com",
      created_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };

    let resolveFirst!: (value: MemberInfo[]) => void;
    const firstMembers = new Promise<MemberInfo[]>((resolve) => {
      resolveFirst = resolve;
    });

    const api = createMockApi({
      orgs: {
        listOrgMembers: vi.fn((id: string) => {
          if (id === "org-1") {
            return firstMembers;
          }
          if (id === "org-2") {
            return Promise.resolve([member2]);
          }
          return Promise.reject(new Error("Failed to load org-3"));
        }),
        listOrgInvites: vi.fn(async (id: string) => (id === "org-2" ? [invite2] : [])),
      },
    });

    const { rerender } = render(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage orgId="org-1" />
      </AnkhApiProvider>,
    );

    rerender(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage orgId="org-2" />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("fresh-user")).toBeInTheDocument();
    expect(screen.getByText("fresh-invite@example.com")).toBeInTheDocument();

    resolveFirst([member1]);
    await firstMembers;
    await waitFor(() => expect(screen.getByText("fresh-user")).toBeInTheDocument());
    expect(screen.queryByText("stale-user")).not.toBeInTheDocument();

    rerender(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage orgId="org-3" />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("Failed to load org-3")).toBeInTheDocument();
    expect(screen.queryByText("fresh-user")).not.toBeInTheDocument();
    expect(screen.queryByText("fresh-invite@example.com")).not.toBeInTheDocument();
  });

  it("surfaces errors when revoking a device session fails", async () => {
    const notify = vi.fn();
    const session: DeviceSessionInfo = {
      id: "device-1",
      device_name: "Desktop",
      platform: "macos",
      status: "active",
      created_at: "2026-01-01T00:00:00Z",
      last_used_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const api = createMockApi({
      deviceSessions: {
        listDeviceSessions: vi.fn(async () => [session]),
        revokeDeviceSession: vi.fn(async () => {
          throw new Error("Revoke failed");
        }),
      },
    });

    render(
      <AnkhApiProvider api={api}>
        <DeviceSessionsPanel notify={notify} />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("Desktop")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Revoke failed")).toBeInTheDocument();
    expect(screen.getByText("Desktop")).toBeInTheDocument();
    expect(notify).toHaveBeenCalledWith("Revoke failed", "error");
  });

  it("skips invite fetching and hides the invites card when canManage is false", async () => {
    const member: MemberInfo = {
      user_id: "user-2",
      username: "bob",
      email: "bob@example.com",
      role: "member",
    };
    const invite: InviteInfo = {
      id: "invite-1",
      email: "pending@example.com",
      created_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const listOrgInvites = vi.fn(async () => [invite]);
    const api = createMockApi({
      orgs: {
        listOrgMembers: vi.fn(async () => [member]),
        listOrgInvites,
      },
    });

    const { rerender } = render(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage={false} orgId={ORG.id} />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("bob")).toBeInTheDocument();
    expect(listOrgInvites).not.toHaveBeenCalled();
    expect(screen.queryByText("Invites")).not.toBeInTheDocument();

    rerender(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage orgId={ORG.id} />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("pending@example.com")).toBeInTheDocument();
    expect(listOrgInvites).toHaveBeenCalledTimes(1);

    rerender(
      <AnkhApiProvider api={api}>
        <OrgMembersPanel canManage={false} orgId={ORG.id} />
      </AnkhApiProvider>,
    );

    await waitFor(() => expect(screen.queryByText("Invites")).not.toBeInTheDocument());
    expect(screen.queryByText("pending@example.com")).not.toBeInTheDocument();
    expect(listOrgInvites).toHaveBeenCalledTimes(1);
  });

  it("surfaces load errors in DeviceSessionsPanel and clears them on success", async () => {
    const failingApi = createMockApi({
      deviceSessions: {
        listDeviceSessions: vi.fn(async () => {
          throw new Error("Device list unavailable");
        }),
      },
    });
    const session: DeviceSessionInfo = {
      id: "device-1",
      device_name: "Desktop",
      platform: "macos",
      status: "active",
      created_at: "2026-01-01T00:00:00Z",
      last_used_at: "2026-01-01T00:00:00Z",
      expires_at: "2026-01-02T00:00:00Z",
    };
    const succeedingApi = createMockApi({
      deviceSessions: {
        listDeviceSessions: vi.fn(async () => [session]),
      },
    });

    const { rerender } = render(
      <AnkhApiProvider api={failingApi}>
        <DeviceSessionsPanel />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("Device list unavailable")).toBeInTheDocument();

    rerender(
      <AnkhApiProvider api={succeedingApi}>
        <DeviceSessionsPanel />
      </AnkhApiProvider>,
    );

    expect(await screen.findByText("Desktop")).toBeInTheDocument();
    expect(screen.queryByText("Device list unavailable")).not.toBeInTheDocument();
  });

  it("submits the signup page and navigates to the dashboard", async () => {
    const signup = vi.fn(async () => USER);
    const api = createMockApi({ auth: { signup } });
    renderWithAuth(
      <Routes>
        <Route element={<SignupPage dashboardPath="/app" />} path="/signup" />
        <Route element={<p>App route</p>} path="/app" />
      </Routes>,
      api,
      "/signup",
    );

    await screen.findByRole("heading", { name: "Create account" });
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "carol@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "carol" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "a secure long password" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "a secure long password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign up" }));

    expect(await screen.findByText("App route")).toBeInTheDocument();
    expect(signup).toHaveBeenCalled();
  });

  it("tells a waitlisted signup to confirm its email", async () => {
    const waitlisted = {
      ...USER,
      email: "carol@example.com",
      state: "unverified_waitlisted",
    };
    const signup = vi.fn(async () => waitlisted);
    const resendVerification = vi.fn(async () => undefined);
    const api = createMockApi({
      auth: {
        getWaitlistStatus: vi.fn(async () => ({ waitlist_enabled: true, question: null })),
        resendVerification,
        signup,
      },
    });
    renderWithAuth(
      <Routes>
        <Route element={<SignupPage dashboardPath="/app" />} path="/signup" />
        <Route element={<p>App route</p>} path="/app" />
      </Routes>,
      api,
      "/signup",
    );

    await screen.findByRole("heading", { name: "Create account" });
    expect(await screen.findByText(/confirm your email to join the waitlist/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "carol@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "carol" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "a secure long password" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "a secure long password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign up" }));

    expect(await screen.findByRole("heading", { name: "Check your email" })).toBeInTheDocument();
    expect(screen.getByText(/Your account is then on the waitlist/)).toBeInTheDocument();
    expect(screen.queryByText("App route")).not.toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Resend verification email" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Resend verification email" }));
    await waitFor(() => expect(resendVerification).toHaveBeenCalledTimes(1));
  });

  it("requests a password reset and confirms submission", async () => {
    const requestPasswordReset = vi.fn(async () => undefined);
    const api = createMockApi({ auth: { requestPasswordReset } });
    renderWithAuth(
      <Routes>
        <Route element={<ForgotPasswordPage />} path="/forgot" />
      </Routes>,
      api,
      "/forgot",
    );

    await screen.findByRole("heading", { name: "Forgot password" });
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "alice@example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reset email" }));

    expect(
      await screen.findByText("If an account exists, a reset link is on its way."),
    ).toBeInTheDocument();
    expect(requestPasswordReset).toHaveBeenCalledWith("alice@example.com");
  });

  it("clears a prior error when NewOrgForm submits a valid organization", async () => {
    const createOrg = vi.fn(async () => ORG);
    const notify = vi.fn();
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        createOrg,
      },
    });

    renderWithAuth(
      <CurrentOrgProvider storageKey={null}>
        <NewOrgForm notify={notify} />
      </CurrentOrgProvider>,
      api,
    );

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "api" } });
    fireEvent.click(screen.getByRole("button", { name: "Create organization" }));
    expect(await screen.findByText("This name is reserved")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "acme" } });
    fireEvent.click(screen.getByRole("button", { name: "Create organization" }));

    await waitFor(() =>
      expect(createOrg).toHaveBeenCalledWith({ name: "acme", display_name: null }),
    );
    expect(screen.queryByText("This name is reserved")).not.toBeInTheDocument();
    expect(notify).toHaveBeenCalledWith("Created Test Org.", "success");
  });

  it("validates organization display name length in NewOrgForm before submitting", async () => {
    const createOrg = vi.fn(async () => ORG);
    const api = createMockApi({
      auth: {
        getCurrentUser: vi.fn(async () => ({ user: USER })),
      },
      orgs: {
        createOrg,
      },
    });

    renderWithAuth(
      <CurrentOrgProvider storageKey={null}>
        <NewOrgForm />
      </CurrentOrgProvider>,
      api,
    );

    const displayNameInput = screen.getByLabelText("Display name");
    expect(displayNameInput).toHaveAttribute("maxLength", String(ORG_DISPLAY_NAME_MAX_LENGTH));

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "acme" } });
    fireEvent.change(displayNameInput, {
      target: { value: "x".repeat(ORG_DISPLAY_NAME_MAX_LENGTH + 1) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create organization" }));

    expect(
      await screen.findByText(
        `Display name must be at most ${ORG_DISPLAY_NAME_MAX_LENGTH} characters`,
      ),
    ).toBeInTheDocument();
    expect(createOrg).not.toHaveBeenCalled();

    const validDisplayName = "x".repeat(ORG_DISPLAY_NAME_MAX_LENGTH);
    fireEvent.change(displayNameInput, { target: { value: `  ${validDisplayName}  ` } });
    fireEvent.click(screen.getByRole("button", { name: "Create organization" }));

    await waitFor(() =>
      expect(createOrg).toHaveBeenCalledWith({ name: "acme", display_name: validDisplayName }),
    );
  });

  it("decodes WaitlistStatusResponse from the waitlist-status endpoint", async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce({ waitlist_enabled: true })
      .mockResolvedValueOnce({ waitlist_enabled: false });
    const api = createAnkhApi(request as never);

    expect((await api.auth.getWaitlistStatus()).waitlist_enabled).toBe(true);
    expect((await api.auth.getWaitlistStatus()).waitlist_enabled).toBe(false);
    expect(request).toHaveBeenNthCalledWith(1, "/api/v1/auth/waitlist-status");
    expect(request).toHaveBeenNthCalledWith(2, "/api/v1/auth/waitlist-status");
  });

  it("decodes ValidateResetTokenResponse from the validate-reset-token endpoint", async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce({ valid: true })
      .mockResolvedValueOnce({ valid: false });
    const api = createAnkhApi(request as never);

    expect(await api.auth.validateResetToken("good-token")).toBe(true);
    expect(await api.auth.validateResetToken("bad-token")).toBe(false);
    expect(request).toHaveBeenNthCalledWith(1, "/api/v1/auth/validate-reset-token", {
      method: "POST",
      body: JSON.stringify({ token: "good-token" }),
    });
    expect(request).toHaveBeenNthCalledWith(2, "/api/v1/auth/validate-reset-token", {
      method: "POST",
      body: JSON.stringify({ token: "bad-token" }),
    });
  });

  it("fetches OrgMemberInfo from the membership endpoint", async () => {
    const request = vi.fn(async () => ({
      user_id: "user-1",
      username: "alice",
      role: "owner",
    }));
    const api = createAnkhApi(request as never);
    const membership = await api.orgs.getMyMembership("org/1");

    expect(request).toHaveBeenCalledWith("/api/v1/orgs/org%2F1/membership");
    expect(membership).toEqual({
      user_id: "user-1",
      username: "alice",
      role: "owner",
    });
  });
});

function OrgProbe({ id, seen }: { id: string; seen: string[] }) {
  const { isLoading, org } = useOrg(id);
  const view = isLoading ? "loading" : (org?.name ?? "missing");
  seen.push(view);
  return <span>{view}</span>;
}

describe("useOrg", () => {
  it("reports loading, never a missing org, before the org arrives", async () => {
    const seen: string[] = [];
    renderWithAuth(
      <CurrentOrgProvider storageKey={null}>
        <OrgProbe id={ORG.id} seen={seen} />
      </CurrentOrgProvider>,
    );

    expect(await screen.findByText(ORG.name)).toBeInTheDocument();
    expect(seen).not.toContain("missing");
  });
});

describe("createJsonRequest", () => {
  it("keeps the JSON content type when a caller adds headers", async () => {
    const fetchImpl = vi.fn(async () => new Response("{}", { status: 200 }));
    await createJsonRequest(fetchImpl as unknown as typeof fetch)("/x", {
      headers: { "X-Trace": "1" },
      method: "POST",
    });
    const init = fetchImpl.mock.calls[0]?.[1] as RequestInit;
    expect(init.headers).toEqual({ "Content-Type": "application/json", "X-Trace": "1" });
  });

  it("throws ApiError on non-JSON error responses", async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response("<html><body>502 Bad Gateway</body></html>", {
          status: 502,
          headers: { "Content-Type": "text/html" },
        }),
    );

    await expect(
      createJsonRequest(fetchImpl as unknown as typeof fetch)("/x"),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 502,
      message: "Request failed with 502",
      code: null,
    });
    await expect(
      createJsonRequest(fetchImpl as unknown as typeof fetch)("/x"),
    ).rejects.toBeInstanceOf(ApiError);
  });

  it("extracts structured message and code from JSON error responses", async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ error: { code: "INVALID_TOKEN", message: "Token expired" } }),
          { status: 401 },
        ),
    );

    await expect(
      createJsonRequest(fetchImpl as unknown as typeof fetch)("/x"),
    ).rejects.toMatchObject({
      status: 401,
      message: "Token expired",
      code: "INVALID_TOKEN",
    });
  });
});
