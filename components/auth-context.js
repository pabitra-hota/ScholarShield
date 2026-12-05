"use client";
import React, { createContext, useContext, useEffect, useState, useCallback } from "react";
const AuthContext = createContext(undefined);
export function AuthProvider({ children }) {
    const [user, setUser] = useState(null);
    const [isLoading, setIsLoading] = useState(true);
    const refresh = useCallback(async () => {
        try {
            const res = await fetch("/api/auth/me", { cache: "no-store" });
            const data = await res.json();
            if (data.authenticated && data.user) {
                setUser(data.user);
            }
            else {
                setUser(null);
            }
        }
        catch {
            setUser(null);
        }
        finally {
            setIsLoading(false);
        }
    }, []);
    useEffect(() => {
        // eslint-disable-next-line react-hooks/set-state-in-effect -- state is set only after the fetch resolves
        refresh();
    }, [refresh]);
    const authenticate = async (endpoint, payload, fallbackError) => {
        try {
            const res = await fetch(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });
            const data = await res.json();
            if (!res.ok) {
                return { success: false, error: data.error || fallbackError };
            }
            setUser(data.user);
            return { success: true };
        }
        catch {
            return { success: false, error: "Network error occurred during authentication." };
        }
    };
    const login = (email, password) => authenticate("/api/auth/login", { email, password }, "Login failed");
    const register = (name, email, password) => authenticate("/api/auth/register", { name, email, password }, "Sign up failed");
    const logout = async () => {
        try {
            await fetch("/api/auth/logout", { method: "POST" });
        }
        finally {
            setUser(null);
        }
    };
    return (<AuthContext.Provider value={{
            user,
            isAuthenticated: !!user,
            isLoading,
            login,
            register,
            logout,
            refresh,
        }}>
      {children}
    </AuthContext.Provider>);
}
export function useAuth() {
    const context = useContext(AuthContext);
    if (context === undefined) {
        throw new Error("useAuth must be used within an AuthProvider");
    }
    return context;
}
