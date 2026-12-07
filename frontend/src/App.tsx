import { useEffect, useState } from "react";

type BackendState = "checking" | "ok" | "unavailable";

// Phase 01 skeleton: shows that the SPA is served and that /api reaches the backend.
// The real UI is built in Phase 06.
export function App() {
  const [backend, setBackend] = useState<BackendState>("checking");

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/health", { signal: controller.signal, cache: "no-store" })
      .then((res) => setBackend(res.ok ? "ok" : "unavailable"))
      .catch(() => {
        if (!controller.signal.aborted) setBackend("unavailable");
      });
    return () => controller.abort();
  }, []);

  return (
    <main className="shell">
      <h1>DevSecOps Platform</h1>
      <p className="muted">Phase 01 — Docker Foundation. No analysis features yet.</p>
      <p>
        Backend: <span className={`status status-${backend}`}>{backend}</span>
      </p>
      <p>
        <a href="/sonarqube/">SonarQube (read-only)</a>
      </p>
    </main>
  );
}
