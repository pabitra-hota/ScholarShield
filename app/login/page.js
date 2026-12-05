"use client";
import { Suspense, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { ShieldCheck, Lock, Mail, User, UserPlus, LogIn, Eye, EyeOff, ArrowRight, Loader2, AlertCircle, CheckCircle2, Globe2, Search, } from "lucide-react";
import { useAuth } from "@/components/auth-context";

function AuthForm({ initialMode }) {
    const router = useRouter();
    const { login, register, isAuthenticated } = useAuth();
    const [mode, setMode] = useState(initialMode);
    const [name, setName] = useState("");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [confirmPassword, setConfirmPassword] = useState("");
    const [showPassword, setShowPassword] = useState(false);
    const [isLoading, setIsLoading] = useState(false);
    const [errorMessage, setErrorMessage] = useState(null);

    const isSignUp = mode === "signup";

    useEffect(() => {
        if (isAuthenticated) {
            router.push("/dashboard");
        }
    }, [isAuthenticated, router]);

    const switchMode = (nextMode) => {
        setMode(nextMode);
        setErrorMessage(null);
        setConfirmPassword("");
    };

    const handleSubmit = async (e) => {
        e.preventDefault();
        setErrorMessage(null);
        if (isSignUp && name.trim().length < 2) {
            setErrorMessage("Please enter your full name (at least 2 characters).");
            return;
        }
        if (!email.trim() || !password) {
            setErrorMessage("Please enter both your email and password.");
            return;
        }
        if (password.length < 6) {
            setErrorMessage("Password must be at least 6 characters.");
            return;
        }
        if (isSignUp && password !== confirmPassword) {
            setErrorMessage("Passwords do not match. Please re-enter them.");
            return;
        }
        setIsLoading(true);
        try {
            const result = isSignUp
                ? await register(name.trim(), email.trim(), password)
                : await login(email.trim(), password);
            if (result.success) {
                router.push("/dashboard");
                router.refresh();
            }
            else {
                setErrorMessage(result.error || (isSignUp ? "Could not create account." : "Invalid email or password."));
            }
        }
        catch {
            setErrorMessage("An unexpected error occurred. Please try again.");
        }
        finally {
            setIsLoading(false);
        }
    };

    return (<div className="max-w-md w-full mx-auto space-y-6">
            {/* Mode Switcher: Log In vs Create Account */}
            <div className="grid grid-cols-2 p-1 rounded-lg bg-muted border border-border">
              <button type="button" onClick={() => switchMode("login")} className={`flex items-center justify-center gap-2 py-2 px-3 rounded-md text-sm font-semibold transition-colors ${!isSignUp
            ? "bg-card text-foreground shadow-sm"
            : "text-muted-foreground hover:text-foreground"}`}>
                <LogIn className="w-4 h-4"/>
                <span>Log In</span>
              </button>
              <button type="button" onClick={() => switchMode("signup")} className={`flex items-center justify-center gap-2 py-2 px-3 rounded-md text-sm font-semibold transition-colors ${isSignUp
            ? "bg-card text-foreground shadow-sm"
            : "text-muted-foreground hover:text-foreground"}`}>
                <UserPlus className="w-4 h-4"/>
                <span>Sign Up</span>
              </button>
            </div>

            <div className="space-y-1.5">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-foreground">
                {isSignUp ? "Create Your Account" : "Log In to ScholarShield"}
              </h1>
              <p className="text-sm sm:text-[15px] text-muted-foreground leading-relaxed">
                {isSignUp
            ? "Register a free student account to track scans, Scam DNA clusters, and analytics."
            : "Access your verification reports, Scam DNA clusters, and analytics dashboard."}
              </p>
            </div>

            {errorMessage && (<div className="p-4 rounded-lg bg-red-500/10 border border-red-500/25 text-red-700 dark:text-red-400 text-sm flex items-start gap-3">
                <AlertCircle className="w-5 h-5 shrink-0 mt-0.5"/>
                <div className="space-y-0.5">
                  <span className="font-semibold">
                    {isSignUp ? "Registration Failed" : "Authentication Failed"}
                  </span>
                  <p>{errorMessage}</p>
                </div>
              </div>)}

            <form onSubmit={handleSubmit} className="space-y-4">
              {isSignUp && (<div className="space-y-2">
                  <label htmlFor="signup-name" className="text-sm font-semibold text-foreground flex items-center gap-2">
                    <User className="w-4 h-4 text-primary"/>
                    Full Name
                  </label>
                  <input id="signup-name" type="text" autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Ananya Sharma" className="w-full h-11 px-4 rounded-lg border border-border bg-background text-foreground text-[15px] placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary transition-colors" required/>
                </div>)}

              <div className="space-y-2">
                <label htmlFor="login-email" className="text-sm font-semibold text-foreground flex items-center gap-2">
                  <Mail className="w-4 h-4 text-primary"/>
                  Email Address
                </label>
                <input id="login-email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@university.edu" className="w-full h-11 px-4 rounded-lg border border-border bg-background text-foreground text-[15px] placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary transition-colors" required/>
              </div>

              <div className="space-y-2">
                <label htmlFor="login-password" className="text-sm font-semibold text-foreground flex items-center gap-2">
                  <Lock className="w-4 h-4 text-primary"/>
                  Password
                </label>
                <div className="relative">
                  <input id="login-password" type={showPassword ? "text" : "password"} autoComplete={isSignUp ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} placeholder={isSignUp ? "At least 6 characters" : "Enter your password"} className="w-full h-11 px-4 pr-11 rounded-lg border border-border bg-background text-foreground text-[15px] placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary transition-colors" required/>
                  <button type="button" onClick={() => setShowPassword(!showPassword)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground p-1 rounded-md transition-colors" aria-label={showPassword ? "Hide password" : "Show password"}>
                    {showPassword ? <EyeOff className="w-4 h-4"/> : <Eye className="w-4 h-4"/>}
                  </button>
                </div>
              </div>

              {isSignUp && (<div className="space-y-2">
                  <label htmlFor="signup-confirm-password" className="text-sm font-semibold text-foreground flex items-center gap-2">
                    <Lock className="w-4 h-4 text-primary"/>
                    Confirm Password
                  </label>
                  <input id="signup-confirm-password" type={showPassword ? "text" : "password"} autoComplete="new-password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} placeholder="Re-enter your password" className="w-full h-11 px-4 rounded-lg border border-border bg-background text-foreground text-[15px] placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 focus:border-primary transition-colors" required/>
                </div>)}

              <button type="submit" disabled={isLoading} className="w-full h-12 px-4 rounded-lg bg-primary text-white text-base font-semibold shadow-sm hover:bg-primary/90 transition-colors flex items-center justify-center gap-2 disabled:opacity-70 disabled:pointer-events-none">
                {isLoading ? (<>
                    <Loader2 className="w-4 h-4 animate-spin"/>
                    <span>{isSignUp ? "Creating Account..." : "Verifying Credentials..."}</span>
                  </>) : (<>
                    <span>{isSignUp ? "Create Account & Sign In" : "Log In to ScholarShield"}</span>
                    <ArrowRight className="w-4 h-4"/>
                  </>)}
              </button>
            </form>

            <div className="text-center text-sm text-muted-foreground">
              {isSignUp ? (<>
                  Already have an account?{" "}
                  <button type="button" onClick={() => switchMode("login")} className="font-semibold text-primary hover:underline">
                    Log In
                  </button>
                </>) : (<>
                  New to ScholarShield?{" "}
                  <button type="button" onClick={() => switchMode("signup")} className="font-semibold text-primary hover:underline">
                    Create an account
                  </button>
                </>)}
            </div>

            <div className="text-center pt-1">
              <Link href="/" className="text-sm text-muted-foreground hover:text-primary transition-colors inline-flex items-center gap-1">
                <span>Back to Public Scholarship Scanner</span>
              </Link>
            </div>
          </div>);
}

function AuthFormWithQuery() {
    const searchParams = useSearchParams();
    const initialMode = searchParams.get("mode") === "signup" ? "signup" : "login";
    return <AuthForm key={initialMode} initialMode={initialMode}/>;
}

export default function LoginPage() {
    return (<div className="min-h-[calc(100vh-4.25rem)] flex items-center justify-center py-10 sm:py-14 px-4 sm:px-6 lg:px-8 bg-background">
      <div className="w-full max-w-5xl rounded-xl border border-border bg-card shadow-md overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        {/* Left Column: Deep Navy Corporate Branding Section */}
        <div className="lg:col-span-5 bg-[#142B4F] p-8 sm:p-10 text-white flex flex-col justify-between">
          <div className="space-y-6">
            <Link href="/" className="inline-flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-primary flex items-center justify-center text-white">
                <ShieldCheck className="w-5 h-5"/>
              </div>
              <span className="font-bold text-xl tracking-tight text-white">
                ScholarShield
              </span>
            </Link>

            <div className="space-y-2.5 pt-2">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-white/10 text-blue-200 text-xs font-semibold">
                <Lock className="w-3.5 h-3.5"/>
                Student &amp; Analyst Portal
              </span>
              <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight leading-snug">
                Defending Academic Aid with Verified Intelligence
              </h2>
              <p className="text-sm sm:text-[15px] text-slate-300 leading-relaxed">
                ScholarShield equips students, academic evaluators, and university advisors with multi-layered scholarship fraud detection.
              </p>
            </div>
          </div>

          {/* Core Feature Highlights */}
          <div className="space-y-4 py-8">
            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-white/10 flex items-center justify-center text-blue-300 shrink-0 mt-0.5">
                <Globe2 className="w-4 h-4"/>
              </div>
              <div>
                <h4 className="text-sm font-semibold text-white">Domain Provenance Verification</h4>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Real-time RDAP age checks and anti-spoofing heuristics.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-white/10 flex items-center justify-center text-blue-300 shrink-0 mt-0.5">
                <CheckCircle2 className="w-4 h-4"/>
              </div>
              <div>
                <h4 className="text-sm font-semibold text-white">Advance-Fee Scam Defense</h4>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Flags upfront processing fees, wire requests, and crypto demands.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-white/10 flex items-center justify-center text-blue-300 shrink-0 mt-0.5">
                <Search className="w-4 h-4"/>
              </div>
              <div>
                <h4 className="text-sm font-semibold text-white">Accredited Registry Matching</h4>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Cross-checks against 25+ certified international scholarship bodies.
                </p>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-white/15 text-xs text-slate-300 flex items-center justify-between">
            <span>HttpOnly Session Auth</span>
            <span>Scrypt Password Hashing</span>
          </div>
        </div>

        {/* Right Column: Log In / Sign Up Card */}
        <div className="lg:col-span-7 p-8 sm:p-12 flex flex-col justify-center bg-card">
          <Suspense fallback={<div className="max-w-md w-full mx-auto h-64 rounded-lg bg-muted/40 animate-pulse"/>}>
            <AuthFormWithQuery />
          </Suspense>
        </div>
      </div>
    </div>);
}
