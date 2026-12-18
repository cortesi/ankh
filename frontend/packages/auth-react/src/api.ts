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
  revokeDeviceSession(id: string, userId?: string, proof?: ActionProof): Promise<void>;
}

export interface AnkhApi {
  providers: ReturnType<typeof providerApi>;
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
    providers: providerApi(request),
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
      revokeDeviceSession: (id, userId, proof) =>
        request<void>(`/api/v1/device-sessions/${encodeURIComponent(id)}`, {
          ...accountScope(userId, proof),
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

export type ActionProof = { code: string } | { providerProof: string };
export type SignInMethods = {
  password: boolean;
  providers: string[];
  recovery_codes: number;
  password_removal: boolean;
};

function accountScope(id?: string, proof?: ActionProof) {
  if (!id) return {};
  const headers: Record<string, string> = { "X-Ankh-User": id };
  if (proof && "code" in proof) headers["X-Ankh-Recovery-Code"] = proof.code;
  if (proof && "providerProof" in proof) headers["X-Ankh-Provider-Proof"] = proof.providerProof;
  return { headers };
}

function post<T>(
  request: JsonRequest,
  path: string,
  body: unknown,
  id?: string,
  proof?: ActionProof,
) {
  return request<T>(path, {
    ...accountScope(id, proof),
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
    methods: (id: string) => request<SignInMethods>("/api/v1/me/sign-in-methods", accountScope(id)),
    unlink: (id: string, provider: string, proof?: ActionProof) =>
      request<void>("/api/v1/me/sign-in-methods/" + encodeURIComponent(provider), {
        method: "DELETE",
        ...accountScope(id, proof),
      }),
    removePassword: (id: string, proof?: ActionProof) =>
      request<void>("/api/v1/me/password", { method: "DELETE", ...accountScope(id, proof) }),
    enrollPassword: (id: string, password: string, code: string) =>
      post<void>(request, "/api/v1/me/password/enroll", { password, code }, id),
    prepareCodes: (id: string) =>
      post<{ codes: string[]; set_id: string }>(
        request,
        "/api/v1/me/recovery-codes/prepare",
        {},
        id,
      ),
    confirmCodes: (id: string, set_id: string, code?: string) =>
      post<void>(
        request,
        "/api/v1/me/recovery-codes/confirm",
        { set_id, acknowledged: true, code },
        id,
      ),
    startRecovery: (identifier: string, code: string) =>
      post<{ providers: string[]; codes: string[]; recovery_id: string }>(
        request,
        "/api/v1/auth/recovery/start",
        { identifier, code },
      ),
    cancelRecovery: (recovery_id: string) =>
      post<void>(request, "/api/v1/auth/recovery/cancel", { recovery_id }),
    completeRecovery: (recovery_id: string, password: string, disconnect: string[]) =>
      post<void>(request, "/api/v1/auth/recovery/complete", {
        recovery_id,
        password,
        disconnect,
        acknowledged: true,
      }),
    revoke: (id: string, session: string, proof?: ActionProof) =>
      request<void>(`/api/v1/sessions/${encodeURIComponent(session)}`, {
        method: "DELETE",
        ...accountScope(id, proof),
      }),
    logoutEverywhere: (id: string, proof?: ActionProof) =>
      post<void>(request, "/api/v1/auth/logout-everywhere", {}, id, proof),
    authenticate: (id: string, body: ReauthenticateRequest) =>
      post<void>(request, "/api/v1/auth/reauthenticate", body, id),
    changePassword: (id: string, body: ChangePasswordRequest, proof?: ActionProof) =>
      post<void>(request, "/api/v1/auth/change-password", body, id, proof),
    changeEmail: (id: string, body: ChangeEmailRequest, proof?: ActionProof) =>
      post<void>(request, "/api/v1/auth/change-email", body, id, proof),
    answer: (id: string) =>
      request<SignupAnswer | null>("/api/v1/auth/signup-answer", accountScope(id)),
    updateAnswer: (id: string, body: SignupAnswer) =>
      request<void>("/api/v1/auth/signup-answer", {
        method: "PUT",
        body: JSON.stringify(body),
        ...accountScope(id),
      }),
    preview: (id: string) => request<ClosurePreview>("/api/v1/account/closure", accountScope(id)),
    close: (id: string, proof?: ActionProof) =>
      request<void>("/api/v1/account/closure", { method: "DELETE", ...accountScope(id, proof) }),
  };
}

export type Provider = "github" | "google";
export type ProviderIntent = "login" | "signup" | "link" | "revoke";
export interface PendingProvider {
  provider: Provider;
  intent: Exclude<ProviderIntent, "login">;
  destination: string;
  email?: string | null;
  username?: string | null;
  target?: string;
  invited?: boolean;
}

function providerApi(request: JsonRequest) {
  const base = "/api/v1/auth/providers";
  return {
    list: () =>
      request<{
        providers: Array<{ provider: Provider; login: boolean; signup: boolean; link: boolean }>;
      }>(base),
    invitation: (token: string) => post<void>(request, base + "/invitation", { token }),
    start: (
      provider: Provider,
      body: {
        intent: ProviderIntent;
        destination: string;
        target?: string;
        invite_token?: string | null;
        org_invite_token?: string | null;
      },
      user?: string,
    ) => post<{ authorize_url: string }>(request, base + "/" + provider + "/start", body, user),
    pending: (id: string, user?: string) =>
      post<PendingProvider>(request, base + "/pending", { id }, user),
    contact: (id: string, provider: Provider, email: string) =>
      post<void>(request, base + "/contact", { id, provider, email }),
    verify: (id: string, provider: Provider, token: string) =>
      post<{ codes: string[] }>(request, base + "/verify", { id, provider, token }),
    authenticate: (id: string, user: string, password: string) =>
      post<void>(request, "/api/v1/auth/reauthenticate", { password, pending_id: id }, user),
    complete: (
      body: {
        id: string;
        provider: Provider;
        intent: "signup" | "link";
        username?: string;
        acknowledged?: boolean;
        question_key?: string;
        answer?: string;
        recovery_code?: string;
      },
      user?: string,
    ) => post<{ destination: string }>(request, base + "/complete", body, user),
  };
}
