import { isVerified, isWaitlisted } from "./standing";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Alert, Button, Spinner } from "@ankh/ui";
import type { DeviceAuthorizationDetails } from "@ankh/types";
import { ApiError, asMessage } from "./api";
import { DefaultFrame, VerificationBanner, type SharedPageProps } from "./components";
import { useAuth, useAnkhApi } from "./context";
import { forgetRequest, rememberRequest, resume } from "./links";

export function AuthorizeDevicePage({
  frame = DefaultFrame,
  loginPath = "/login",
  signupPath = "/signup",
  settingsPath = "/settings",
}: SharedPageProps & { settingsPath?: string }) {
  const [params] = useSearchParams();
  const request = params.get("request");
  const { user, isLoading } = useAuth();
  return frame({
    title: "Sign in on a device",
    children: !request ? (
      <Alert variant="error">Start sign-in again from your app.</Alert>
    ) : isLoading ? (
      <Spinner />
    ) : (
      <Confirmation
        key={request + ":" + user?.id}
        {...{ request, loginPath, signupPath, settingsPath }}
      />
    ),
  });
}

function Confirmation({
  request,
  loginPath,
  signupPath,
  settingsPath,
}: {
  request: string;
  loginPath: string;
  signupPath: string;
  settingsPath: string;
}) {
  const { authorization } = useAnkhApi();
  const { user, logout, refresh } = useAuth();
  const [details, setDetails] = useState<DeviceAuthorizationDetails | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const destination = "/authorize-device?request=" + encodeURIComponent(request);
  useEffect(() => {
    let current = true;
    setDetails(null);
    setError("");
    void authorization.read(request).then(
      (result) => {
        if (!current) return;
        if (result.account && result.account.id === user?.id && !isVerified(result.account))
          rememberRequest(request);
        else forgetRequest(request);
        setDetails(result);
      },
      (caught) => {
        if (!current) return;
        if (caught instanceof ApiError && [400, 403].includes(caught.status))
          forgetRequest(request);
        setError(asMessage(caught));
      },
    );
    return () => {
      current = false;
    };
  }, [authorization, request, user, attempt]);

  async function run(action: "cancel" | "confirm" | "switch") {
    if (busy) return;
    setBusy(true);
    try {
      if (action === "switch") {
        await logout();
        forgetRequest(request);
        return;
      }
      const confirmation = details?.confirmation;
      const result =
        action === "cancel"
          ? await authorization.cancel(request)
          : confirmation && (await authorization.confirm({ request, confirmation }));
      if (result) {
        forgetRequest(request);
        window.location.replace(result.callback_url);
      }
    } catch (caught) {
      if (caught instanceof ApiError && [400, 403].includes(caught.status)) forgetRequest(request);
      setDetails(null);
      setError(asMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  if (error || (details && details.account?.id !== user?.id))
    return (
      <Alert variant="error">
        {error || "The account has changed."}{" "}
        <Button
          onClick={async () => {
            await refresh();
            setAttempt((i) => i + 1);
          }}
        >
          Check again
        </Button>
        <p>If the request expired, start sign-in again from your app.</p>
      </Alert>
    );
  if (!details) return <Spinner />;
  const { account } = details;
  return (
    <div className="ankh-form">
      <p>
        Continue only if you requested sign-in on <strong>{details.device_name}</strong> (
        {details.platform}).
      </p>
      {account ? (
        <>
          <p>
            Signed in as <strong>{account.username}</strong> ({account.email}).
          </p>
          {!isVerified(account) ? <VerificationBanner /> : null}
          {isWaitlisted(account) ? (
            <Alert>
              Your account is on the waitlist. Start sign-in again when you receive access.
            </Alert>
          ) : null}
          {details.at_limit ? (
            <Alert>
              Your device limit is full.{" "}
              <Link to={settingsPath + "#sessions"} target="_blank" rel="noreferrer">
                Revoke a device in Settings
              </Link>
              , then return here.
            </Alert>
          ) : null}
          {isVerified(account) &&
          !isWaitlisted(account) &&
          !details.at_limit &&
          details.confirmation ? (
            <Button id="authorize-device" disabled={busy} onClick={() => void run("confirm")}>
              Allow this device
            </Button>
          ) : (
            <Button disabled={busy} onClick={() => void refresh()}>
              Check again
            </Button>
          )}
          <Button disabled={busy} variant="secondary" onClick={() => void run("switch")}>
            Switch account
          </Button>
        </>
      ) : (
        <nav className="ankh-auth-links">
          <Link to={resume(loginPath, destination)}>Log in</Link>
          <Link to={resume(signupPath, destination)}>Create account</Link>
        </nav>
      )}
      <Button disabled={busy} variant="ghost" onClick={() => void run("cancel")}>
        Cancel
      </Button>
    </div>
  );
}
