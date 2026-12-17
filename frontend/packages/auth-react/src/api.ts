import type {
  AuthMeResponse,
  ChangeEmailRequest,
  ChangePasswordRequest,
  ClosurePreview,
  DeviceAuthorizationDetails,
  DeviceAuthorizationResponse,
  DeviceConfirmationRequest,
  PublicCapabilities,
  PendingInvitation,
  ReauthenticateRequest,
  SignupAnswer,
  VerificationRequest,
  VerifyEmailRequest,
  VerifyEmailResponse,
  VerificationStatus,
  WebSessionsResponse,
  CreateOrgInput,
  DeviceSessionInfo,
  EmailTopicPreference,
  EmailTopicsResponse,
  UpdateEmailTopicRequest,
  InviteInfo,
  LoginRequest,
  MemberInfo,
  OrgInfo,
  OrgInviteDetails,
  OrgMemberInfo,
  SignupRequest,
  UserInfo,
  ValidateResetTokenResponse,
  WaitlistStatusResponse,
} from "@ankh/types";

export class ApiError extends Error {
  status: number;
  code: string | null;

  constructor(status: number, message: string, code: string | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

interface ErrorPayload {
  error?: {
    code?: string;
    message?: string;
  };
}

export type JsonRequest = <T>(path: string, init?: RequestInit) => Promise<T>;

export interface AnkhAuthApi {
  signup(request: SignupRequest): Promise<UserInfo>;
  login(request: LoginRequest): Promise<UserInfo>;
  logout(userId?: string): Promise<void>;
  getCurrentUser(): Promise<AuthMeResponse>;
  getWaitlistStatus(): Promise<WaitlistStatusResponse>;
  verifyEmail(input: VerifyEmailRequest): Promise<VerifyEmailResponse>;
  verificationStatus(userId?: string): Promise<VerificationStatus>;
  resendVerification(userId?: string): Promise<void>;
  requestPasswordReset(email: string): Promise<void>;
  validateResetToken(token: string): Promise<boolean>;
  resetPassword(token: string, newPassword: string): Promise<void>;
}

export interface AnkhOrgApi {
  listOrgs(): Promise<OrgInfo[]>;
  createOrg(input: CreateOrgInput): Promise<OrgInfo>;
  getOrg(id: string): Promise<OrgInfo>;
  getMyMembership(id: string): Promise<OrgMemberInfo>;
  leaveOrg(id: string): Promise<void>;
  listOrgMembers(id: string): Promise<MemberInfo[]>;
  removeOrgMember(orgId: string, memberId: string): Promise<void>;
  listOrgInvites(id: string): Promise<InviteInfo[]>;
  inviteToOrg(id: string, inviteEmail: string): Promise<InviteInfo>;
  cancelInvite(orgId: string, inviteId: string): Promise<void>;
  beginOrgInvite(token: string): Promise<PendingInvitation>;
  getOrgInviteDetails(token: string): Promise<OrgInviteDetails>;
  acceptOrgInvite(token: string, id?: string): Promise<OrgInfo>;
}

export interface AnkhDeviceSessionApi {
  listDeviceSessions(userId?: string): Promise<DeviceSessionInfo[]>;
  revokeDeviceSession(id: string, userId?: string): Promise<void>;
}

export interface AnkhApi {
  account: ReturnType<typeof accountApi>;
  authorization: ReturnType<typeof authorizationApi>;
  auth: AnkhAuthApi;
  emailTopics: {
    list(): Promise<EmailTopicsResponse>;
    update(key: string, request: UpdateEmailTopicRequest): Promise<EmailTopicPreference>;
  };
  orgs: AnkhOrgApi;
  deviceSessions: AnkhDeviceSessionApi;
}

export function createJsonRequest(fetchImpl: typeof fetch = fetch): JsonRequest {
  return async function jsonRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await fetchImpl(path, {
      credentials: "same-origin",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...init.headers,
      },
    });

    if (!response.ok) {
      if (response.status === 503) {
        throw new ApiError(503, "Service temporarily unavailable. Please try again shortly.");
      }
      const payload = await parseErrorPayload(response);
      throw new ApiError(
        response.status,
        payload?.error?.message ?? `Request failed with ${response.status}`,
        payload?.error?.code ?? null,
      );
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await safeJson<T>(response)) as T;
  };
}

export function createAnkhApi(request: JsonRequest = createJsonRequest()): AnkhApi {
  return {
    account: accountApi(request),
    authorization: authorizationApi(request),
    auth: {
      signup: (body) => post<UserInfo>(request, "/api/v1/auth/signup", body),
      login: (body) => post<UserInfo>(request, "/api/v1/auth/login", body),
      logout: (id) => post<void>(request, "/api/v1/auth/logout", {}, id),
      getCurrentUser: () => request<AuthMeResponse>("/api/v1/auth/me"),
      getWaitlistStatus: () => request<WaitlistStatusResponse>("/api/v1/auth/waitlist-status"),
      verifyEmail: (input) =>
        post<VerifyEmailResponse>(request, "/api/v1/auth/verify-email", input),
      verificationStatus: (id) =>
        request<VerificationStatus>("/api/v1/auth/verification-status", accountScope(id)),
      resendVerification: (id) => post<void>(request, "/api/v1/auth/resend-verification", {}, id),
      requestPasswordReset: (email) =>
        post<void>(request, "/api/v1/auth/forgot-password", { email }),
      validateResetToken: async (token) =>
        (
          await post<ValidateResetTokenResponse>(request, "/api/v1/auth/validate-reset-token", {
            token,
          })
        ).valid,
      resetPassword: (token, newPassword) =>
        post<void>(request, "/api/v1/auth/reset-password", {
          token,
          new_password: newPassword,
        }),
    },
    emailTopics: {
      list: () => request<EmailTopicsResponse>("/api/v1/me/email-topics"),
      update: (key, body) =>
        request<EmailTopicPreference>(`/api/v1/me/email-topics/${encodeURIComponent(key)}`, {
          method: "PUT",
          body: JSON.stringify(body),
        }),
    },
    orgs: {
      listOrgs: () => request<OrgInfo[]>("/api/v1/orgs"),
      createOrg: (body) => post<OrgInfo>(request, "/api/v1/orgs", body),
      getOrg: (id) => request<OrgInfo>(`/api/v1/orgs/${encodeURIComponent(id)}`),
      getMyMembership: (id) =>
        request<OrgMemberInfo>(`/api/v1/orgs/${encodeURIComponent(id)}/membership`),
      leaveOrg: (id) => post<void>(request, `/api/v1/orgs/${encodeURIComponent(id)}/leave`, {}),
      listOrgMembers: (id) =>
        request<MemberInfo[]>(`/api/v1/orgs/${encodeURIComponent(id)}/members`),
      removeOrgMember: (orgId, memberId) =>
        request<void>(
          `/api/v1/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(memberId)}`,
          { method: "DELETE" },
        ),
      listOrgInvites: (id) =>
        request<InviteInfo[]>(`/api/v1/orgs/${encodeURIComponent(id)}/invites`),
      inviteToOrg: (id, invite_email) =>
        post<InviteInfo>(request, `/api/v1/orgs/${encodeURIComponent(id)}/invites`, {
          invite_email,
        }),
      cancelInvite: (orgId, inviteId) =>
        request<void>(
          `/api/v1/orgs/${encodeURIComponent(orgId)}/invites/${encodeURIComponent(inviteId)}`,
          { method: "DELETE" },
        ),
      beginOrgInvite: (token) =>
        post<PendingInvitation>(request, "/api/v1/org-invites", {
          token,
        } satisfies VerificationRequest),
      getOrgInviteDetails: (token) =>
        request<OrgInviteDetails>(`/api/v1/org-invites/${encodeURIComponent(token)}`),
      acceptOrgInvite: (token, id) =>
        post<OrgInfo>(request, `/api/v1/org-invites/${encodeURIComponent(token)}/accept`, {}, id),
    },
    deviceSessions: {
      listDeviceSessions: (id) =>
        request<DeviceSessionInfo[]>("/api/v1/device-sessions", accountScope(id)),
      revokeDeviceSession: (id, userId) =>
        request<void>(`/api/v1/device-sessions/${encodeURIComponent(id)}`, {
          ...accountScope(userId),
          method: "DELETE",
        }),
    },
  };
}

export function asMessage(caught: unknown) {
  if (caught instanceof Error) {
    return caught.message;
  }
  return "Something went wrong";
}

function accountScope(id?: string) {
  return id ? { headers: { "X-Ankh-User": id } } : {};
}

function post<T>(request: JsonRequest, path: string, body: unknown, id?: string) {
  return request<T>(path, {
    ...accountScope(id),
    method: "POST",
    body: JSON.stringify(body),
  });
}

async function parseErrorPayload(response: Response): Promise<ErrorPayload | null> {
  try {
    const parsed = await safeJson<unknown>(response);
    return parsed && typeof parsed === "object" ? (parsed as ErrorPayload) : null;
  } catch {
    return null;
  }
}

async function safeJson<T>(response: Response): Promise<T | null> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  return JSON.parse(text) as T;
}

function authorizationApi(request: JsonRequest) {
  const url = "/api/v1/device/authorize";
  return {
    read: (id: string) => request<DeviceAuthorizationDetails>(`${url}/${encodeURIComponent(id)}`),
    confirm: (body: DeviceConfirmationRequest) =>
      post<DeviceAuthorizationResponse>(request, url, body),
    cancel: (id: string) =>
      request<DeviceAuthorizationResponse>(`${url}/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  };
}

function accountApi(request: JsonRequest) {
  return {
    capabilities: () => request<PublicCapabilities>("/api/v1/auth/capabilities"),
    confirmEmail: (body: VerificationRequest) =>
      post<void>(request, "/api/v1/auth/confirm-email-change", body),
    sessions: (id: string, cursor?: string) =>
      request<WebSessionsResponse>(
        "/api/v1/sessions" + (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""),
        accountScope(id),
      ),
    revoke: (id: string, session: string) =>
      request<void>(`/api/v1/sessions/${encodeURIComponent(session)}`, {
        method: "DELETE",
        ...accountScope(id),
      }),
    logoutEverywhere: (id: string) => post<void>(request, "/api/v1/auth/logout-everywhere", {}, id),
    authenticate: (id: string, body: ReauthenticateRequest) =>
      post<void>(request, "/api/v1/auth/reauthenticate", body, id),
    changePassword: (id: string, body: ChangePasswordRequest) =>
      post<void>(request, "/api/v1/auth/change-password", body, id),
    changeEmail: (id: string, body: ChangeEmailRequest) =>
      post<void>(request, "/api/v1/auth/change-email", body, id),
    answer: (id: string) =>
      request<SignupAnswer | null>("/api/v1/auth/signup-answer", accountScope(id)),
    updateAnswer: (id: string, body: SignupAnswer) =>
      request<void>("/api/v1/auth/signup-answer", {
        method: "PUT",
        body: JSON.stringify(body),
        ...accountScope(id),
      }),
    preview: (id: string) => request<ClosurePreview>("/api/v1/account/closure", accountScope(id)),
    close: (id: string) =>
      request<void>("/api/v1/account/closure", { method: "DELETE", ...accountScope(id) }),
  };
}
