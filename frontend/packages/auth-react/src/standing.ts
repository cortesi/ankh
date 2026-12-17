import type { UserInfo } from "@ankh/types";

export function isVerified(user?: UserInfo | null) {
  return user?.state === "active" || user?.state === "verified_waitlisted";
}
export function isWaitlisted(user?: UserInfo | null) {
  return user?.state === "verified_waitlisted" || user?.state === "unverified_waitlisted";
}
