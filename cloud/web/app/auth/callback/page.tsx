"use client";
import { Suspense, useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";

function CallbackInner() {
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

export default function AuthCallback() {
  return (
    <Suspense fallback={<p>Signing in…</p>}>
      <CallbackInner />
    </Suspense>
  );
}
