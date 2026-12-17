import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { ApiError, createAnkhApi, createJsonRequest } from "./api";
import { pendingRequest, rememberRequest, forgetRequest } from "./links";
import { AuthProvider } from "./context";
import { AuthorizeDevicePage } from "./device";
import {
  VerifyEmailPage,
  SignupPage,
  VerificationBanner,
  AcceptOrgInvitePage,
  LoginPage,
} from "./components";
import { AccountSettings, ConfirmEmailChangePage } from "./settings";

const alice = { id: "a", username: "alice", email: "alice@example.test", state: "active" as const };
const question = {
  key: "one",
  prompt: "What would you listen to?",
  help: null,
  required: true,
  limit: 2,
};
const button = (name: string) => screen.getByRole("button", { name });
function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

afterEach(() => {
  cleanup();
  const request = pendingRequest();
  if (request) forgetRequest(request);
  vi.useRealTimers();
});

it("retains the draft when registration fails and the question changes", async () => {
  const api = createAnkhApi();
  api.auth.getCurrentUser = vi.fn(async () => ({ user: null }));
  api.auth.getWaitlistStatus = vi
    .fn()
    .mockResolvedValueOnce({ waitlist_enabled: true, question })
    .mockResolvedValue({
      waitlist_enabled: true,
      question: { ...question, key: "two", prompt: "Revised question" },
    });
  const submitted = Promise.withResolvers<typeof alice>();
  api.auth.signup = vi
    .fn()
    .mockRejectedValueOnce(new ApiError(503, "Try again."))
    .mockReturnValue(submitted.promise);
  render(
    <MemoryRouter>
      <AuthProvider api={api}>
        <SignupPage initialEmail={alice.email} />
      </AuthProvider>
    </MemoryRouter>,
  );
  await screen.findByLabelText(question.prompt);
  fill("Password", "a different long password");
  fill("Confirm password", "a different long password");
  fireEvent.click(button("Sign up"));
  expect(screen.getByRole("alert")).toHaveTextContent(/at least 3/);
  expect(screen.getByLabelText("Username")).toHaveFocus();
  fill("Username", "Alice");
  fireEvent.click(button("Sign up"));
  expect(screen.getByRole("alert")).toHaveTextContent(/answer/);
  fill(question.prompt, "🎵🎵🎵");
  fireEvent.click(button("Sign up"));
  expect(api.auth.signup).not.toHaveBeenCalled();
  fill(question.prompt, "  🎵🎵 ");
  fireEvent.click(button("Sign up"));
  expect(await screen.findByLabelText("Revised question")).toHaveValue("  🎵🎵 ");
  expect(api.auth.signup).toHaveBeenCalledTimes(1);
  fireEvent.click(button("Sign up"));
  expect(button("Sign up")).toBeDisabled();
  fireEvent.click(button("Sign up"));
  expect(api.auth.signup).toHaveBeenCalledTimes(2);
  expect(api.auth.signup).toHaveBeenLastCalledWith(
    expect.objectContaining({ question_key: "two", answer: "🎵🎵", username: "alice" }),
  );
});

it("keeps an invitation secret out of links and requires acceptance after login", async () => {
  const api = createAnkhApi();
  api.auth.getCurrentUser = vi.fn(async () => ({ user: null }));
  api.auth.getWaitlistStatus = vi.fn(async () => ({ waitlist_enabled: false, question: null }));
  api.auth.login = vi.fn(async () => alice);
  api.orgs.beginOrgInvite = vi.fn(async () => ({ request: "opaque" }));
  api.orgs.getOrgInviteDetails = vi.fn(async () => ({
    org_name: "studio",
    org_display_name: "Studio",
    invite_email: alice.email,
  }));
  api.orgs.acceptOrgInvite = vi.fn(() => new Promise(() => {}));
  render(
    <MemoryRouter initialEntries={["/signup?org_invite=secret"]}>
      <AuthProvider api={api}>
        <Routes>
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/accept-org-invite" element={<AcceptOrgInvitePage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  await screen.findByText(/invited to join Studio/);
  expect(api.orgs.beginOrgInvite).toHaveBeenCalledWith("secret");
  for (const link of screen.getAllByRole("link"))
    expect(link.getAttribute("href")).not.toContain("secret");
  fireEvent.click(screen.getByText("Log in"));
  await screen.findByLabelText("Password");
  fill("Email or Username", "alice");
  fill("Password", "old");
  fireEvent.click(button("Log in"));
  await screen.findByText(/Signed in as/);
  expect(api.orgs.acceptOrgInvite).not.toHaveBeenCalled();
  fireEvent.click(button("Accept invite"));
  expect(api.orgs.acceptOrgInvite).toHaveBeenCalledWith("opaque", "a");
});

it("waits for an explicit button before confirming and trusts only the server callback", async () => {
  const original = window.location;
  const replace = vi.fn();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...original, replace },
  });
  try {
    const api = createAnkhApi();
    api.auth.getCurrentUser = vi.fn(async () => ({ user: alice }));
    api.authorization.read = vi.fn(async () => ({
      account: alice,
      at_limit: false,
      confirmation: "proof",
      device_name: "Desktop",
      platform: "macos" as const,
    }));
    const result = Promise.withResolvers<{ callback_url: string }>();
    api.authorization.confirm = vi.fn(() => result.promise);
    render(
      <MemoryRouter initialEntries={["/authorize-device?request=id&callback_url=invalid"]}>
        <AuthProvider api={api}>
          <AuthorizeDevicePage />
        </AuthProvider>
      </MemoryRouter>,
    );
    const allow = await screen.findByRole("button", { name: "Allow this device" });
    expect(api.authorization.confirm).not.toHaveBeenCalled();
    fireEvent.click(allow);
    fireEvent.click(allow);
    expect(api.authorization.confirm).toHaveBeenCalledExactlyOnceWith({
      request: "id",
      confirmation: "proof",
    });
    const url = "http://127.0.0.1:1234/callback?code=example";
    await act(async () => result.resolve({ callback_url: url }));
    expect(replace).toHaveBeenCalledExactlyOnceWith(url);
  } finally {
    Object.defineProperty(window, "location", { configurable: true, value: original });
  }
});

function settings() {
  const api = createAnkhApi();
  api.auth.getCurrentUser = vi.fn(async () => ({ user: alice }));
  api.account.capabilities = vi.fn(async () => ({
    signup_question: null,
    organizations: false,
    org_invites: false,
    closure_retention: null,
    reports: false,
  }));
  api.account.sessions = vi.fn(async () => ({ sessions: [], next_cursor: null }));
  api.deviceSessions.listDeviceSessions = vi.fn(async () => []);
  api.emailTopics.list = vi.fn(async () => ({
    user_id: alice.id,
    email: alice.email,
    topics: [],
    verified: true,
  }));
  return api;
}

it("requires explicit resubmission after recent proof and clears a draft after an account switch", async () => {
  const api = settings();
  api.account.changeEmail = vi
    .fn()
    .mockRejectedValueOnce(new ApiError(403, "Verify", "reauth_required"))
    .mockResolvedValue(undefined);
  api.account.authenticate = vi.fn().mockResolvedValue(undefined);
  render(
    <MemoryRouter initialEntries={["/settings#security"]}>
      <AuthProvider api={api}>
        <AccountSettings topics={{}} />
      </AuthProvider>
    </MemoryRouter>,
  );
  await screen.findByLabelText("New email address");
  expect(screen.getByRole("region", { name: "Security" })).toHaveFocus();
  expect(screen.queryByText("Close account")).toBeNull();
  fill("New email address", "new@example.test");
  fireEvent.click(button("Request email change"));
  await screen.findByLabelText("Current password for " + alice.email);
  fill("Current password for " + alice.email, "valid");
  fireEvent.click(button("Verify password"));
  await screen.findByText(/Review your change/);
  expect(api.account.changeEmail).toHaveBeenCalledExactlyOnceWith("a", {
    email: "new@example.test",
  });
  const pending = Promise.withResolvers<{ user: typeof alice }>();
  api.auth.getCurrentUser = vi.fn(() => pending.promise);
  act(() => {
    window.dispatchEvent(new StorageEvent("storage", { key: "ankh.session-change" }));
  });
  expect(screen.getByLabelText("New email address")).not.toBeVisible();
  await act(async () =>
    pending.resolve({ user: { ...alice, id: "b", username: "bob", email: "bob@example.test" } }),
  );
  expect(screen.getByLabelText("New email address")).toHaveValue("");
  expect(screen.queryByText(/alice/)).toBeNull();
  expect(api.account.changeEmail).toHaveBeenCalledTimes(1);
});

it("scopes browser sessions and account changes to the displayed UUID", async () => {
  const fetcher = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 }),
  );
  const { account } = createAnkhApi(createJsonRequest(fetcher));
  await account.sessions("a", "before/x");
  await account.revoke("a", "public/id");
  await account.logoutEverywhere("a");
  await account.updateAnswer("a", { question_key: "one", answer: "" });
  expect(fetcher.mock.calls.map(([path]) => path)).toEqual([
    "/api/v1/sessions?cursor=before%2Fx",
    "/api/v1/sessions/public%2Fid",
    "/api/v1/auth/logout-everywhere",
    "/api/v1/auth/signup-answer",
  ]);
  for (const [, init] of fetcher.mock.calls)
    expect(init).toMatchObject({ headers: { "X-Ankh-User": "a" } });
});

it("shows ownership blockers and never offers deletion for a sole owner", async () => {
  const api = settings();
  api.account.capabilities = vi.fn(async () => ({
    organizations: true,
    org_invites: true,
    signup_question: question,
    closure_retention: "Terms",
    reports: false,
  }));
  api.account.preview = vi.fn(async () => ({
    retention: "Terms",
    owned_organizations: ["Studio"],
    memberships: 1,
    web_sessions: 1,
    device_sessions: 0,
    product: {},
  }));
  api.orgs.listOrgs = vi.fn(async () => []);
  api.account.answer = vi.fn(async () => ({ question_key: question.key, answer: "ok" }));
  render(
    <MemoryRouter>
      <AuthProvider api={api}>
        <AccountSettings topics={{}} />
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(await screen.findByText(/Transfer ownership first/)).toHaveTextContent("Studio");
  expect(screen.queryByText("Permanently close account")).toBeNull();
  expect(screen.getByLabelText(question.prompt)).toHaveValue("ok");
});

it("requires email confirmation and reports success after the cookie expires", async () => {
  const api = settings();
  api.auth.getCurrentUser = vi
    .fn()
    .mockResolvedValueOnce({ user: alice })
    .mockResolvedValue({ user: null });
  api.account.confirmEmail = vi.fn().mockResolvedValue(undefined);
  render(
    <MemoryRouter initialEntries={["/confirm-email-change?token=secret"]}>
      <AuthProvider api={api}>
        <ConfirmEmailChangePage />
      </AuthProvider>
    </MemoryRouter>,
  );
  await waitFor(() => expect(api.auth.getCurrentUser).toHaveBeenCalled());
  expect(api.account.confirmEmail).not.toHaveBeenCalled();
  fireEvent.click(button("Confirm new address"));
  await screen.findByText(/Email changed/);
  expect(api.account.confirmEmail).toHaveBeenCalledExactlyOnceWith({ token: "secret" });
});

it("holds a resend for its cooldown", async () => {
  vi.useFakeTimers();
  const api = settings();
  api.auth.verificationStatus = vi
    .fn()
    .mockResolvedValueOnce({ state: "unknown", resend_after_seconds: 0 })
    .mockResolvedValue({ state: "queued", resend_after_seconds: 10 });
  api.auth.resendVerification = vi.fn().mockResolvedValue(undefined);
  await act(async () => {
    render(
      <AuthProvider api={api}>
        <VerificationBanner />
      </AuthProvider>,
    );
  });
  const resend = button("Resend verification email");
  await act(async () => {
    fireEvent.click(resend);
  });
  expect(resend).toBeDisabled();
  expect(screen.getByText(/email is queued/)).toBeVisible();
  await act(async () => vi.advanceTimersByTimeAsync(10000));
  expect(resend).toBeEnabled();
});

it.each(["authorize-device", "accept-org-invite"])(
  "resumes the bound %s after verification",
  async (route) => {
    const api = settings();
    rememberRequest("opaque");
    api.auth.verifyEmail = vi.fn(async () => ({
      matched_session: true,
      next_step: "/" + route + "?request=opaque",
    }));
    render(
      <MemoryRouter initialEntries={["/verify-email?token=proof&request=forged"]}>
        <AuthProvider api={api}>
          <Routes>
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route path={"/" + route} element={<p>Awaiting approval</p>} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText("Awaiting approval")).toBeVisible();
    expect(api.auth.verifyEmail).toHaveBeenCalledExactlyOnceWith({
      token: "proof",
      request: "opaque",
    });
    expect(pendingRequest()).toBeNull();
  },
);

it("ignores an unbound return URL on another browser", async () => {
  const api = settings();
  api.auth.verifyEmail = vi.fn(async () => ({ matched_session: false, next_step: null }));
  render(
    <MemoryRouter
      initialEntries={["/verify-email?token=proof&request=opaque&redirect=/authorize-device"]}
    >
      <AuthProvider api={api}>
        <VerifyEmailPage />
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(await screen.findByText("Your email has been verified.")).toBeVisible();
  expect(screen.getByText(/Return to the browser where you started/)).toBeVisible();
  expect(api.auth.verifyEmail).toHaveBeenCalledExactlyOnceWith({ token: "proof", request: null });
});

it("keeps a newer request when verification for an earlier one finishes", async () => {
  const api = settings();
  rememberRequest("first");
  api.auth.verifyEmail = vi.fn(async () => {
    rememberRequest("second");
    return { matched_session: true, next_step: "/authorize-device?request=first" };
  });
  render(
    <MemoryRouter initialEntries={["/verify-email?token=proof"]}>
      <AuthProvider api={api}>
        <Routes>
          <Route path="/verify-email" element={<VerifyEmailPage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(await screen.findByText("Your email has been verified.")).toBeVisible();
  expect(pendingRequest()).toBe("second");
});
