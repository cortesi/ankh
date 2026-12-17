import { useLayoutEffect } from "react";
import { useLocation } from "react-router-dom";

// Keep the token in the current route only. A reload or history navigation must
// open a clean URL. The original React Router entry still drives this render.
export function useCleanLink() {
  const location = useLocation();
  useLayoutEffect(() => {
    if (
      location.pathname !== window.location.pathname ||
      location.search !== window.location.search
    )
      return;
    const params = new URLSearchParams(location.search);
    for (const name of ["token", "invite", "org_invite"]) params.delete(name);
    const search = params.size ? "?" + params.toString() : "";
    if (search !== location.search)
      window.history.replaceState(window.history.state, "", location.pathname + search);
  }, [location]);
}

export function resume(path: string, destination: string) {
  return path + "?redirect=" + encodeURIComponent(destination);
}

export function invitePath(id: string) {
  return "/accept-org-invite?request=" + encodeURIComponent(id);
}

// Store only an opaque reference in the initiating tab. The server checks
// its binding cookie, the verified account and expiry before naming a route.
const pendingKey = "ankh.pending-request";

export function pendingRequest() {
  try {
    return window.sessionStorage.getItem(pendingKey);
  } catch {
    return null;
  }
}

export function rememberRequest(id: string) {
  try {
    window.sessionStorage.setItem(pendingKey, id);
  } catch {
    /* Verification works even if storage is unavailable. */
  }
}

export function forgetRequest(id: string) {
  if (pendingRequest() !== id) return;
  try {
    window.sessionStorage.removeItem(pendingKey);
  } catch {
    /* The server still rejects a consumed request. */
  }
}
