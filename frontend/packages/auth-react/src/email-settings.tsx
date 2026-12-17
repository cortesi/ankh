import type { EmailTopicPreference, EmailTopicsResponse } from "@ankh/types";
import {
  Alert,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  Field,
  FieldGroup,
  FieldLabel,
} from "@ankh/ui";
import { useEffect, useId, useState, type FormEvent } from "react";
import { ApiError, asMessage } from "./api";
import { useAnkhApi } from "./context";

type Choice = {
  preference: EmailTopicPreference;
  checked: boolean;
  error?: string;
};

function initialChoice(preference: EmailTopicPreference): Choice {
  return { preference, checked: preference.subscribed };
}

function changed({ preference, checked }: Choice) {
  // A checked mismatch requests removal of the previous subscription.
  return preference.address_mismatch ? checked : checked !== preference.subscribed;
}

export function EmailSettings() {
  const { emailTopics } = useAnkhApi();
  const [reload, setReload] = useState(0);
  const [result, setResult] = useState<EmailTopicsResponse | Error | null>(null);

  useEffect(() => {
    let current = true;
    emailTopics.list().then(
      (settings) => {
        if (current) setResult(settings);
      },
      (error) => {
        if (current) setResult(new Error(asMessage(error)));
      },
    );
    return () => {
      current = false;
    };
  }, [emailTopics, reload]);

  function refresh() {
    setResult(null);
    setReload((count) => count + 1);
  }

  if (!result) return <p role="status">Loading email settings…</p>;
  if (result instanceof Error)
    return (
      <Alert variant="error">
        {result.message} <Button onClick={refresh}>Retry</Button>
      </Alert>
    );
  if (!result.topics.length) return null;
  return <EmailForm settings={result} refresh={refresh} reloaded={reload > 0} />;
}

function EmailForm({
  settings,
  refresh,
  reloaded,
}: {
  settings: EmailTopicsResponse;
  refresh: () => void;
  reloaded: boolean;
}) {
  const { emailTopics } = useAnkhApi();
  const prefix = useId();
  const [choices, setChoices] = useState(() => settings.topics.map(initialChoice));
  const [status, setStatus] = useState<"idle" | "saving" | "saved" | "reloaded">(
    reloaded ? "reloaded" : "idle",
  );
  const saving = status === "saving";

  async function save(event: FormEvent) {
    event.preventDefault();
    if (saving || !choices.some(changed)) return;
    setStatus("saving");
    const next = [...choices];
    for (const [index, choice] of choices.entries()) {
      if (!changed(choice)) continue;
      const { topic, revision, address_mismatch } = choice.preference;
      try {
        next[index] = initialChoice(
          await emailTopics.update(topic.key, {
            user_id: settings.user_id,
            email: settings.email,
            expected_revision: revision,
            consent_version: topic.consent_version,
            subscribed: !address_mismatch && choice.checked,
          }),
        );
      } catch (error) {
        if (error instanceof ApiError && error.status === 409) {
          refresh();
          return;
        }
        next[index] = { ...choice, error: asMessage(error) };
      }
    }
    setChoices(next);
    setStatus(next.some(changed) ? "idle" : "saved");
  }

  return (
    <Card>
      <CardHeader>
        <h2 className="ankh-card-title">Email</h2>
        <CardDescription>{settings.email}</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={save}>
          <FieldGroup>
            {status === "reloaded" && (
              <Alert variant="warning">
                Email settings reloaded. Check the address and choose again.
              </Alert>
            )}
            {!settings.verified && (
              <Alert>Verify your email address to subscribe. You can still unsubscribe.</Alert>
            )}
            {choices.map(({ preference, checked, error }, index) => {
              const { topic, address_mismatch, subscribed } = preference;
              const errorId = `${prefix}-error-${index}`;
              return (
                <Field key={topic.key}>
                  <strong>{topic.label}</strong>
                  <FieldLabel>
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={saving || (!settings.verified && !subscribed && !address_mismatch)}
                      aria-describedby={error ? errorId : undefined}
                      onChange={(event) => {
                        const value = event.currentTarget.checked;
                        setStatus("idle");
                        setChoices(
                          choices.map((entry, i) =>
                            i === index ? { preference, checked: value } : entry,
                          ),
                        );
                      }}
                    />{" "}
                    {address_mismatch
                      ? `Unsubscribe my previous address from ${topic.label}. Delivery is off.`
                      : topic.description}
                  </FieldLabel>
                  {error && (
                    <Alert id={errorId} variant="error">
                      {error}
                    </Alert>
                  )}
                </Field>
              );
            })}
            <div>
              <Button type="submit" disabled={saving || !choices.some(changed)}>
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
            {status === "saved" && <Alert variant="success">Email settings saved.</Alert>}
          </FieldGroup>
        </form>
      </CardContent>
    </Card>
  );
}
