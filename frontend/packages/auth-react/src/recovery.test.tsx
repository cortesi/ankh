import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { createAnkhApi, createJsonRequest } from "./api";
import { AuthProvider } from "./context";
import { RecoveryForm } from "./recovery";
import { SecuritySection, revokeWithProvider } from "./settings";
import { MethodsContext } from "./sensitive";

afterEach(cleanup);
const button = (name: string) => screen.getByRole("button", { name });
function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}
function testApi() {
  const api = createAnkhApi();
  api.auth.getCurrentUser = vi.fn().mockResolvedValue({ user: null });
  api.providers.list = vi.fn().mockResolvedValue({ providers: [] });
  api.account.startRecovery = vi.fn().mockResolvedValue({
    providers: ["google", "github"],
    codes: ["code-1", "code-2"],
    recovery_id: "ticket",
  });
  api.account.completeRecovery = vi.fn().mockResolvedValue(undefined);
  api.account.cancelRecovery = vi.fn().mockResolvedValue(undefined);
  return api;
}
async function begin() {
  const api = testApi();
  render(
    <MemoryRouter>
      <AuthProvider api={api}>
        <RecoveryForm />
      </AuthProvider>
    </MemoryRouter>,
  );
  fill("Username or email", "alice");
  fill("Recovery code", "original");
  fireEvent.click(button("Use recovery code"));
  await screen.findByText("code-1");
  expect(api.account.startRecovery).toHaveBeenCalledWith("alice", "original");
  return api;
}
it("requires a saved replacement set and disconnects only the selected provider", async () => {
  const api = await begin();
  fireEvent.click(screen.getByLabelText("Disconnect google"));
  fill("New password", "a brand new password");
  fill("Confirm new password", "a brand new password");
  expect(button("Recover account")).toBeDisabled();
  fireEvent.click(screen.getByLabelText("I saved my new recovery codes"));
  fireEvent.click(button("Recover account"));
  await waitFor(() =>
    expect(api.account.completeRecovery).toHaveBeenCalledWith("ticket", "a brand new password", [
      "google",
    ]),
  );
  expect(screen.queryByText("code-1")).toBeNull();
});
it("cancels a ticket without applying the draft", async () => {
  const api = await begin();
  fireEvent.click(button("Cancel recovery"));
  await screen.findByLabelText("Recovery code");
  expect(api.account.cancelRecovery).toHaveBeenCalledWith("ticket");
  expect(api.account.completeRecovery).not.toHaveBeenCalled();
});
it("reserves the last code for replacement and sends it only at confirmation", async () => {
  const api = testApi();
  api.account.prepareCodes = vi.fn().mockResolvedValue({ set_id: "set", codes: ["new"] });
  api.account.confirmCodes = vi.fn().mockResolvedValue(undefined);
  const user = {
    id: "a",
    username: "alice",
    email: "alice@example.test",
    state: "active" as const,
  };
  render(
    <MemoryRouter>
      <AuthProvider api={api}>
        <MethodsContext.Provider
          value={{
            methods: {
              password: false,
              password_removal: false,
              recovery_codes: 1,
              providers: ["google"],
            },
            reload: vi.fn(),
          }}
        >
          <SecuritySection user={user} />
        </MethodsContext.Provider>
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(button("Add password")).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Remove password" })).toBeNull();
  fireEvent.click(button("Replace recovery codes"));
  await screen.findByText("new");
  expect(api.account.prepareCodes).toHaveBeenCalledWith("a");
  expect(button("Activate new codes")).toBeDisabled();
  fill("Recovery code for " + user.email, "old");
  fireEvent.click(screen.getByLabelText("I saved my new recovery codes"));
  fireEvent.click(button("Activate new codes"));
  await waitFor(() => expect(api.account.confirmCodes).toHaveBeenCalledWith("a", "set", "old"));
});
it("sends provider and code proof only to scoped actions", async () => {
  const fetcher = vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 }),
  );
  const api = createAnkhApi(createJsonRequest(fetcher));
  await revokeWithProvider(api, "a", "device:d", "proof");
  await api.account.removePassword("a", { code: "old" });
  await api.account.revoke("a", "browser");
  expect(fetcher.mock.calls[0]).toMatchObject([
    "/api/v1/device-sessions/d",
    { headers: { "X-Ankh-User": "a", "X-Ankh-Provider-Proof": "proof" } },
  ]);
  expect(fetcher.mock.calls[1]).toMatchObject([
    "/api/v1/me/password",
    { headers: { "X-Ankh-User": "a", "X-Ankh-Recovery-Code": "old" } },
  ]);
  expect(fetcher.mock.calls[2][1]?.headers).toEqual({
    "Content-Type": "application/json",
    "X-Ankh-User": "a",
  });
  await expect(revokeWithProvider(api, "a", "wrong", "proof")).rejects.toThrow("Unknown session");
});

it("explains why recovery code setup needs a verified email", async () => {
  render(
    <MemoryRouter>
      <AuthProvider api={testApi()}>
        <MethodsContext.Provider
          value={{
            methods: { password: true, password_removal: false, recovery_codes: 0, providers: [] },
            reload: vi.fn(),
          }}
        >
          <SecuritySection
            user={{
              id: "a",
              email: "alice@example.test",
              username: "alice",
              state: "unverified_waitlisted",
            }}
          />
        </MethodsContext.Provider>
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(
    await screen.findByText("Verify your email before you set up recovery codes."),
  ).toBeVisible();
  expect(screen.queryByRole("button", { name: "Get recovery codes" })).toBeNull();
});
