import type { OrgInfo, UserInfo, SignupRequest } from "@ankh/types";
import {
  createContext,
  startTransition,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  useRef,
  type PropsWithChildren,
  type ReactNode,
} from "react";
import { Navigate, useLocation } from "react-router-dom";

import { Alert, Button, Spinner } from "@ankh/ui";

import { ApiError, asMessage, type AnkhApi, createAnkhApi } from "./api";
import { AuthContext } from "./auth-context";
import { isWaitlisted } from "./standing";

export interface AuthContextValue {
  user: UserInfo | null;
  isLoading: boolean;
  refresh(): Promise<void>;
  login(email: string, password: string): Promise<UserInfo>;
  signup(request: SignupRequest): Promise<UserInfo>;
  logout(): Promise<void>;
  clearAuthState(): void;
}

export interface CurrentOrgContextValue {
  orgs: OrgInfo[];
  currentOrgId: string | null;
  currentOrg: OrgInfo | null;
  personalOrg: OrgInfo | null;
  isLoading: boolean;
  reload(): Promise<void>;
  setCurrentOrgId(id: string | null): void;
}

export interface AnkhApiProviderProps extends PropsWithChildren {
  api?: AnkhApi;
}

export interface AuthProviderProps extends PropsWithChildren {
  api?: AnkhApi;
}

export interface CurrentOrgProviderProps extends PropsWithChildren {
  routeOrgId?: string | null;
  storageKey?: string | null;
}

export interface ProtectedProps {
  children: ReactNode;
  loadingFallback?: ReactNode;
  loginPath?: string;
}

const DEFAULT_STORAGE_KEY = "ankh.current-org-id";

const ApiContext = createContext<AnkhApi | null>(null);
const CurrentOrgContext = createContext<CurrentOrgContextValue | null>(null);

export function AnkhApiProvider({ api, children }: AnkhApiProviderProps) {
  const resolvedApi = useMemo(() => api ?? createAnkhApi(), [api]);
  return <ApiContext.Provider value={resolvedApi}>{children}</ApiContext.Provider>;
}

export function useAnkhApi() {
  const api = useContext(ApiContext);
  if (!api) {
    throw new Error("useAnkhApi must be used within AnkhApiProvider");
  }
  return api;
}

export function AuthProvider({ api, children }: AuthProviderProps) {
  return (
    <AnkhApiProvider api={api}>
      <AuthStateProvider>{children}</AuthStateProvider>
    </AnkhApiProvider>
  );
}

// Only a change signal crosses tabs. Each tab checks its own cookie with the server.
const SESSION_CHANGE = "ankh.session-change";
export function notifySessionChange() {
  try {
    window.localStorage.setItem(SESSION_CHANGE, crypto.randomUUID());
  } catch {
    // Focus and visibility checks also work without storage.
  }
}

function AuthStateProvider({ children }: PropsWithChildren) {
  const api = useAnkhApi();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const generation = useRef(0);
  const changing = useRef(false);
  const [identity, setIdentity] = useState(0);
  const lastUser = useRef<UserInfo | null>(null);

  const identify = useCallback((account: UserInfo | null) => {
    if (lastUser.current && account && lastUser.current.id !== account.id)
      setIdentity((i) => i + 1);
    lastUser.current = account;
    setUser(account);
    setChecking(false);
    setIsLoading(false);
    setError(null);
  }, []);

  const refresh = useCallback(async () => {
    if (changing.current) return;
    const version = ++generation.current;
    try {
      const response = await api.auth.getCurrentUser();
      if (version === generation.current) identify(response.user);
    } catch (caught) {
      if (version !== generation.current) return;
      if (caught instanceof ApiError && caught.status === 401) identify(null);
      else setError(asMessage(caught));
    }
  }, [api, identify]);

  useEffect(() => {
    void refresh();
    function check() {
      if (document.visibilityState === "hidden" || changing.current) return;
      setChecking(true);
      void refresh();
    }
    function changed(event: StorageEvent) {
      if (event.key !== SESSION_CHANGE) return;
      setChecking(true);
      ++generation.current;
      void refresh();
    }
    function restored(event: PageTransitionEvent) {
      if (event.persisted) check();
    }
    window.addEventListener("pageshow", restored);
    window.addEventListener("focus", check);
    window.addEventListener("storage", changed);
    document.addEventListener("visibilitychange", check);
    return () => {
      ++generation.current;
      window.removeEventListener("pageshow", restored);
      window.removeEventListener("focus", check);
      window.removeEventListener("storage", changed);
      document.removeEventListener("visibilitychange", check);
    };
  }, [refresh]);

  const change = useCallback(
    async <T extends UserInfo | null>(action: () => Promise<T>) => {
      if (changing.current) throw new Error("A sign-in change is already in progress.");
      changing.current = true;
      const version = ++generation.current;
      try {
        const account = await action();
        notifySessionChange();
        if (version !== generation.current)
          throw new Error("Your session changed. Please try again.");
        identify(account);
        return account;
      } finally {
        changing.current = false;
        if (version !== generation.current) void refresh();
      }
    },
    [identify, refresh],
  );

  const login = useCallback(
    (email: string, password: string) => change(() => api.auth.login({ email, password })),
    [api, change],
  );

  const signup = useCallback(
    (request: SignupRequest) => change(() => api.auth.signup(request)),
    [api, change],
  );

  const clearAuthState = useCallback(() => {
    ++generation.current;
    identify(null);
    notifySessionChange();
  }, [identify]);

  const logout = useCallback(async () => {
    try {
      await change(async () => {
        await api.auth.logout(user?.id);
        return null;
      });
    } catch (caught) {
      setError(asMessage(caught));
      throw caught;
    }
  }, [api, change, user?.id]);

  const value = useMemo<AuthContextValue>(
    () => ({ user, isLoading, refresh, login, signup, logout, clearAuthState }),
    [user, isLoading, refresh, login, signup, logout, clearAuthState],
  );

  // Hide private views during a cross-tab check without losing drafts on a failed read.
  const hidden = (checking && !!user) || (isLoading && !!error);
  return (
    <AuthContext.Provider value={value}>
      {error ? (
        <Alert variant="error">
          {error} <Button onClick={() => void refresh()}>Retry</Button>
        </Alert>
      ) : null}
      <div key={identity} style={{ display: hidden ? "none" : "contents" }}>
        {children}
      </div>
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return context;
}

export function CurrentOrgProvider({
  children,
  routeOrgId = null,
  storageKey = DEFAULT_STORAGE_KEY,
}: CurrentOrgProviderProps) {
  const api = useAnkhApi();
  const { isLoading: isAuthLoading, user } = useAuth();
  const generation = useRef(0);
  const [orgs, setOrgs] = useState<OrgInfo[]>([]);
  const [currentOrgId, setCurrentOrgIdState] = useState<string | null>(() =>
    readStoredOrgId(storageKey),
  );
  const [isLoading, setIsLoading] = useState(false);

  const reload = useCallback(async () => {
    const version = ++generation.current;
    if (isAuthLoading) {
      return;
    }
    if (!user || isWaitlisted(user)) {
      setOrgs([]);
      setCurrentOrgIdState(null);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    try {
      const nextOrgs = await api.orgs.listOrgs();
      if (version !== generation.current) return;
      startTransition(() => {
        setOrgs(nextOrgs);
        const personalOrg = findPersonalOrg(nextOrgs);
        setCurrentOrgIdState((current) => {
          const existing = nextOrgs.find((org) => org.id === current);
          return routeOrgId ?? existing?.id ?? personalOrg?.id ?? nextOrgs[0]?.id ?? null;
        });
        setIsLoading(false);
      });
    } catch {
      if (version !== generation.current) return;
      startTransition(() => {
        setIsLoading(false);
      });
    }
  }, [api, isAuthLoading, routeOrgId, user]);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    writeStoredOrgId(storageKey, currentOrgId);
  }, [currentOrgId, storageKey]);

  useEffect(() => {
    if (!routeOrgId || currentOrgId === routeOrgId) {
      return;
    }
    const routeOrg = orgs.find((org) => org.id === routeOrgId);
    if (routeOrg) {
      setCurrentOrgIdState(routeOrg.id);
    }
  }, [currentOrgId, orgs, routeOrgId]);

  const currentOrg = useMemo(
    () => orgs.find((org) => org.id === currentOrgId) ?? null,
    [currentOrgId, orgs],
  );
  const personalOrg = useMemo(() => findPersonalOrg(orgs), [orgs]);

  const value = useMemo<CurrentOrgContextValue>(
    () => ({
      orgs,
      currentOrgId,
      currentOrg,
      personalOrg,
      isLoading,
      reload,
      setCurrentOrgId: setCurrentOrgIdState,
    }),
    [orgs, currentOrgId, currentOrg, personalOrg, isLoading, reload],
  );

  return <CurrentOrgContext.Provider value={value}>{children}</CurrentOrgContext.Provider>;
}

export function useCurrentOrg() {
  const context = useContext(CurrentOrgContext);
  if (!context) {
    throw new Error("useCurrentOrg must be used within CurrentOrgProvider");
  }
  return context;
}

export function Protected({ children, loadingFallback, loginPath = "/login" }: ProtectedProps) {
  const { isLoading, user } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      loadingFallback ?? (
        <Alert>
          <Spinner /> Loading...
        </Alert>
      )
    );
  }
  if (!user) {
    return <Navigate replace state={{ from: location.pathname + location.hash }} to={loginPath} />;
  }
  return <>{children}</>;
}

function readStoredOrgId(storageKey: string | null) {
  if (!storageKey) {
    return null;
  }
  const storage = browserStorage();
  return typeof storage?.getItem === "function" ? storage.getItem(storageKey) : null;
}

function writeStoredOrgId(storageKey: string | null, id: string | null) {
  if (!storageKey) {
    return;
  }
  const storage = browserStorage();
  if (typeof storage?.setItem !== "function" || typeof storage?.removeItem !== "function") {
    return;
  }

  if (id) {
    storage.setItem(storageKey, id);
  } else {
    storage.removeItem(storageKey);
  }
}

function browserStorage() {
  if (typeof window === "undefined") {
    return null;
  }
  return window.localStorage;
}

function findPersonalOrg(orgs: OrgInfo[]) {
  return orgs.find((org) => org.is_personal) ?? null;
}
