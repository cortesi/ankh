import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { createAnkhApi, createJsonRequest, type AnkhApi } from "./api";
import { LoginPage, SignupPage } from "./components";
import { AuthProvider } from "./context";

afterEach(() => {
  cleanup();
  window.history.replaceState(null, "", "/");
});
const account = { id: "user-id", username: "alicia", email: "alicia@example.org", state: "active" };
const flow = "id-1";
const verification = "/login#provider_verify=secret&provider_flow=" + flow;
const pending = {
  provider: "github",
  intent: "signup",
  username: "left-hand",
  destination: "/dashboard",
};
function fixture(signedIn = false) {
  const api = createAnkhApi();
  api.auth.getCurrentUser = vi.fn().mockResolvedValue({ user: signedIn ? account : null });
  api.auth.getWaitlistStatus = vi.fn().mockResolvedValue({
    waitlist_enabled: true,
    question: { prompt: "What would you listen to?", key: "tracks", required: false, limit: 200 },
  });
  api.providers.list = vi.fn().mockResolvedValue({
    providers: [
      { provider: "google", login: true, signup: false, link: true },
      { provider: "github", login: false, signup: true, link: true },
    ],
  });
  api.providers.start = vi.fn().mockRejectedValue(new Error("Temporarily unavailable"));
  api.providers.pending = vi.fn().mockResolvedValue(pending);
  api.providers.contact = vi.fn().mockResolvedValue(undefined);
  api.providers.verify = vi.fn().mockResolvedValue({ codes: ["first-code", "second-code"] });
  api.providers.authenticate = vi.fn().mockResolvedValue(undefined);
  api.providers.complete = vi.fn().mockRejectedValue(new Error("Expired request"));
  api.account.methods = vi.fn().mockResolvedValue({
    password: true,
    providers: [],
    recovery_codes: 0,
    password_removal: false,
  });
  return api;
}
function open(path: string, api: AnkhApi) {
  window.history.replaceState(null, "", path);
  render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider api={api}>
        {path.startsWith("/signup") ? <SignupPage /> : <LoginPage />}
      </AuthProvider>
    </MemoryRouter>,
  );
}
const button = (name: string) => screen.findByRole("button", { name });
it("offers enabled sign-in methods and preserves the browser device request on start", async () => {
  const api = fixture();
  open("/login?redirect=" + encodeURIComponent("/authorize-device?request=test"), api);
  fireEvent.click(await button("Sign in with Google"));
  await screen.findByText("Temporarily unavailable");
  expect(screen.queryByText("Sign in with GitHub")).toBeNull();
  expect(screen.getByLabelText("Password")).toBeEnabled();
  expect(api.providers.start).toHaveBeenCalledWith(
    "google",
    expect.objectContaining({ intent: "login", destination: "/authorize-device?request=test" }),
    undefined,
  );
});
it("sends the signup invitation only to the server and honors the independent signup switch", async () => {
  const api = fixture();
  open("/signup?invite=secret", api);
  fireEvent.click(await button("Sign up with GitHub"));
  await screen.findByText("Temporarily unavailable");
  expect(screen.queryByText("Sign up with Google")).toBeNull();
  expect(window.location.href).not.toContain("secret");
  expect(api.providers.start).toHaveBeenCalledWith(
    "github",
    expect.objectContaining({ intent: "signup", invite_token: "secret" }),
    undefined,
  );
});
it("uses the pending identity despite misleading URL hints and never reveals codes after contact", async () => {
  const api = fixture();
  open("/login?provider_flow=" + flow + "&intent=link&provider=google", api);
  fireEvent.change(await screen.findByLabelText("Email"), {
    target: { value: "Alice@Example.Org" },
  });
  fireEvent.click(await button("Send verification email"));
  await screen.findByText(/Check your email/);
  expect(api.providers.contact).toHaveBeenCalledWith(flow, "github", "alice@example.org");
  expect(api.providers.verify).not.toHaveBeenCalled();
  expect(api.providers.complete).not.toHaveBeenCalled();
});
it("cleans the email link, requires confirmation, then submits the question after code acknowledgment", async () => {
  const api = fixture();
  open(verification, api);
  const confirm = await button("Confirm email");
  expect(window.location.hash).toBe("");
  expect(api.providers.verify).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await screen.findByText("first-code");
  expect(api.providers.verify).toHaveBeenCalledWith(flow, "github", "secret");
  expect(screen.getByLabelText("Username")).toHaveValue("left-hand");
  const submit = await button("Create account");
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText("What would you listen to?"), {
    target: { value: "Piano" },
  });
  fireEvent.click(screen.getByLabelText("I saved my new recovery codes"));
  fireEvent.click(submit);
  await screen.findByText("Expired request");
  expect(api.providers.complete).toHaveBeenCalledWith({
    provider: "github",
    intent: "signup",
    id: flow,
    username: "left-hand",
    question_key: "tracks",
    answer: "Piano",
    acknowledged: true,
  });
});
it("refuses a verification link opened outside the original browser", async () => {
  const api = fixture();
  api.providers.pending = vi.fn().mockRejectedValue(new Error("Wrong binding"));
  open(verification, api);
  await screen.findByText(/original browser/);
  expect(api.providers.verify).not.toHaveBeenCalled();
});
it("preserves a pending link through password rotation and confirms the current account", async () => {
  const api = fixture(true);
  api.providers.pending = vi.fn().mockResolvedValue({ ...pending, intent: "link" });
  open("/login?provider_flow=" + flow, api);
  fireEvent.change(await screen.findByLabelText("Current password"), {
    target: { value: "password" },
  });
  expect(screen.getByText(/Connect GitHub left-hand to alicia/)).toBeVisible();
  fireEvent.click(await button("Connect account"));
  await screen.findByText("Expired request");
  expect(api.providers.authenticate).toHaveBeenCalledWith(flow, account.id, "password");
  expect(api.providers.complete).toHaveBeenCalledWith(
    { id: flow, provider: "github", intent: "link" },
    account.id,
  );
});
it("reserves the last code before linking for passwordless accounts", async () => {
  const api = fixture(true);
  api.providers.pending = vi.fn().mockResolvedValue({ ...pending, intent: "link" });
  api.account.methods = vi
    .fn()
    .mockResolvedValue({ password: false, providers: ["google"], recovery_codes: 1 });
  open("/login?provider_flow=" + flow, api);
  await screen.findByText(/Replace your recovery codes/);
  expect(screen.queryByText("Connect account")).toBeNull();
});
it("requires specific revocation confirmation on return", async () => {
  const api = fixture(true);
  api.providers.pending = vi
    .fn()
    .mockResolvedValue({ ...pending, intent: "revoke", target: "device:phone" });
  api.deviceSessions.revokeDeviceSession = vi
    .fn()
    .mockRejectedValue(new Error("Revocation expired"));
  open("/login?provider_flow=" + flow, api);
  const confirm = await button("Confirm sign-out");
  expect(api.deviceSessions.revokeDeviceSession).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await waitFor(() =>
    expect(api.deviceSessions.revokeDeviceSession).toHaveBeenCalledWith("phone", account.id, {
      providerProof: flow,
    }),
  );
  await screen.findByText("Revocation expired");
});
it("scopes authenticated requests and keeps proof out of the URL", async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
  const api = createAnkhApi(createJsonRequest(fetcher));
  await api.providers.authenticate(flow, account.id, "password");
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/auth/reauthenticate",
    expect.objectContaining({
      headers: expect.objectContaining({ "X-Ankh-User": account.id }),
      body: JSON.stringify({ password: "password", pending_id: flow }),
      cache: "no-store",
      referrerPolicy: "no-referrer",
    }),
  );
});
