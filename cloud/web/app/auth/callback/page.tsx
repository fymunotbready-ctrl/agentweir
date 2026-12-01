"use client";
import { useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";

export default function AuthCallback() {
  const router = useRouter();
  const params = useSearchParams();
  useEffect(() => {
    const token = params.get("token");
    if (token) {
      localStorage.setItem("agentweir_token", token);
      router.push("/dashboard");
    }
  }, [params, router]);
  return <p>Signing in…</p>;
}
