import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AuthProvider, useAuth } from "./context";
import { createAnkhApi, createJsonRequest } from "./api";
import { validatePassword } from "./validation";

afterEach(cleanup);

const alice = {
  id: "alice",
  username: "alice",
  email: "alice@example.test",
  state: "active" as const,
};

function Probe() {
  const { user, logout, refresh } = useAuth();
  return (
    <>
      <p>{user?.email ?? "Signed out"}</p>
      <button onClick={() => void logout().catch(() => {})}>Sign out</button>
      <button onClick={() => void refresh()}>Refresh</button>
    </>
  );
}

it("keeps the session on a failed logout or temporary unavailability", async () => {
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ user: alice }))
    .mockImplementation(async () => new Response("maintenance", { status: 503 }));
  render(
    <AuthProvider api={createAnkhApi(createJsonRequest(fetcher))}>
      <Probe />
    </AuthProvider>,
  );
  await screen.findByText(alice.email);
  fireEvent.click(screen.getByText("Sign out"));
  expect(await screen.findByRole("alert")).toHaveTextContent(/temporarily unavailable/i);
  expect(screen.getByText(alice.email)).toBeVisible();
  fireEvent.click(screen.getByText("Refresh"));
  await screen.findByRole("button", { name: "Retry" });
  expect(screen.queryByText("Signed out")).toBeNull();
});

it("ignores a slow response after logout", async () => {
  const api = createAnkhApi();
  const pending = Promise.withResolvers<{ user: typeof alice }>();
  api.auth.getCurrentUser = vi
    .fn()
    .mockResolvedValueOnce({ user: alice })
    .mockReturnValue(pending.promise);
  api.auth.logout = vi.fn().mockResolvedValue(undefined);
  render(
    <AuthProvider api={api}>
      <Probe />
    </AuthProvider>,
  );
  await screen.findByText(alice.email);
  fireEvent.click(screen.getByText("Refresh"));
  fireEvent.click(screen.getByText("Sign out"));
  await screen.findByText("Signed out");
  await act(async () => pending.resolve({ user: alice }));
  expect(screen.queryByText(alice.email)).toBeNull();
});

it("counts Unicode code points for new passwords", () => {
  expect(validatePassword("🗝".repeat(14))).toBeTruthy();
  expect(validatePassword("🗝".repeat(15))).toBeNull();
});
