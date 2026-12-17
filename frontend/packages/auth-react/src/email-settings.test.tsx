import "@testing-library/jest-dom/vitest";
import type { EmailTopicPreference, EmailTopicsResponse } from "@ankh/types";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";

import { ApiError, createAnkhApi, createJsonRequest, type AnkhApi } from "./api";
import { AnkhApiProvider } from "./context";
import { EmailSettings } from "./email-settings";

const updates: EmailTopicPreference = {
  topic: {
    key: "app-updates",
    label: "App updates",
    description: "Email me the changelog.",
    consent_version: "v1",
  },
  subscribed: false,
  revision: 0,
  address_mismatch: false,
};
const news: EmailTopicPreference = {
  topic: { key: "news", label: "News", description: "Send me news.", consent_version: "v2" },
  subscribed: true,
  revision: 4,
  address_mismatch: false,
};
const settings: EmailTopicsResponse = {
  user_id: "9f0e9292-58d3-4472-9420-cc2d3e394559",
  email: "alice@example.com",
  verified: true,
  topics: [updates, news],
};

function mount(api: AnkhApi) {
  return render(
    <AnkhApiProvider api={api}>
      <EmailSettings />
    </AnkhApiProvider>,
  );
}

function setup(response = settings) {
  const list = vi.fn(async () => response);
  const update = vi.fn<AnkhApi["emailTopics"]["update"]>();
  mount({ ...createAnkhApi(), emailTopics: { list, update } });
  return { list, update, user: userEvent.setup() };
}

afterEach(cleanup);

it("sends only changed topics with all displayed preconditions using the keyboard", async () => {
  const user = userEvent.setup();
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(Response.json(settings))
    .mockResolvedValueOnce(Response.json({ ...updates, subscribed: true, revision: 1 }));
  mount(createAnkhApi(createJsonRequest(fetcher)));
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  await screen.findByText(settings.email);
  expect(fetcher).toHaveBeenCalledWith("/api/v1/me/email-topics", expect.anything());
  await user.tab();
  expect(screen.getByRole("checkbox", { name: updates.topic.description })).toHaveFocus();
  await user.keyboard("[Space]");
  await user.tab();
  await user.tab();
  expect(screen.getByRole("button", { name: "Save" })).toHaveFocus();
  await user.keyboard("[Enter]");
  await screen.findByText("Email settings saved.");
  expect(fetcher).toHaveBeenCalledTimes(2);
  const [url, init] = fetcher.mock.calls[1];
  expect(url).toBe("/api/v1/me/email-topics/app-updates");
  expect(init.method).toBe("PUT");
  expect(JSON.parse(init.body)).toEqual({
    user_id: settings.user_id,
    email: settings.email,
    consent_version: "v1",
    expected_revision: 0,
    subscribed: true,
  });
});

it("discards stale choices after a login in another tab, even at the same revision", async () => {
  const { list, update, user } = setup();
  list.mockResolvedValueOnce({
    ...settings,
    email: "bob@example.com",
    user_id: "76cf7c7f-fcf1-4575-a529-e280371fb24a",
  });
  update.mockRejectedValueOnce(new ApiError(409, "Conflict"));
  await user.click(await screen.findByLabelText(updates.topic.description));
  await user.click(screen.getByText("Save"));
  await screen.findByText("bob@example.com");
  expect(screen.getByLabelText(updates.topic.description)).not.toBeChecked();
  expect(screen.getByText("Save")).toBeDisabled();
  expect(update).toHaveBeenCalledTimes(1);
});

it("keeps the failed choice and retries only that topic", async () => {
  const { update, user } = setup();
  update
    .mockResolvedValueOnce({ ...updates, subscribed: true, revision: 1 })
    .mockRejectedValueOnce(new Error("Try again"))
    .mockResolvedValueOnce({ ...news, subscribed: false, revision: 5 });
  for (const box of await screen.findAllByRole("checkbox")) await user.click(box);
  await user.click(screen.getByText("Save"));
  await screen.findByText("Try again");
  const failed = screen.getByLabelText(news.topic.description);
  expect(failed).not.toBeChecked();
  expect(failed).toHaveAccessibleDescription("Try again");
  expect(screen.getByLabelText(updates.topic.description)).toBeChecked();
  await user.click(screen.getByText("Save"));
  await screen.findByText("Email settings saved.");
  expect(update.mock.calls.map(([key]) => key)).toEqual(["app-updates", "news", "news"]);
});

it("allows only opt-out before verification, including a previous address", async () => {
  const { update, user } = setup({
    ...settings,
    verified: false,
    topics: [updates, { ...news, subscribed: false, address_mismatch: true }],
  });
  await screen.findByText(/Verify your email/);
  expect(screen.getByLabelText(updates.topic.description)).toBeDisabled();
  update.mockResolvedValueOnce({ ...news, subscribed: false, revision: 5 });
  await user.click(screen.getByLabelText(/Unsubscribe my previous address/));
  await user.click(screen.getByText("Save"));
  expect(update).toHaveBeenCalledWith(
    "news",
    expect.objectContaining({ subscribed: false, expected_revision: 4 }),
  );
  expect(screen.getByLabelText(news.topic.description)).toBeDisabled();
});

it("hides an empty catalog", async () => {
  const api = createAnkhApi();
  api.emailTopics.list = async () => ({ ...settings, topics: [] });
  const { container } = mount(api);
  await vi.waitFor(() => expect(container).toBeEmptyDOMElement());
});

it("blocks a second save until the first write returns", async () => {
  const { update, user } = setup({ ...settings, verified: false });
  const pending = Promise.withResolvers<EmailTopicPreference>();
  update.mockReturnValueOnce(pending.promise);
  await user.click(await screen.findByLabelText(news.topic.description));
  await user.click(screen.getByText("Save"));
  const saving = screen.getByRole("button", { name: "Saving…" });
  expect(saving).toBeDisabled();
  await user.click(saving);
  expect(update).toHaveBeenCalledTimes(1);
  expect(update).toHaveBeenCalledWith("news", expect.objectContaining({ subscribed: false }));
  pending.resolve({ ...news, subscribed: false, revision: 5 });
  await screen.findByText("Email settings saved.");
  expect(screen.getByLabelText(news.topic.description)).toBeDisabled();
});
