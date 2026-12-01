import { createContext, useContext } from "react";

import type { AuthContextValue } from "./context";

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useOptionalAuth() {
  return useContext(AuthContext);
}
