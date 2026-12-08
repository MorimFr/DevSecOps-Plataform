import { useEffect, useState } from "react";

type BackendState = "checking" | "ok" | "unavailable";

// Only an http URL on the SonarQube origin is used as a link (ADR-028 option C).
function sonarLink(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    return url.protocol === "http:" && url.hostname === "sonar.localhost" ? url.href : null;
  } catch {
    return null;
  }
}

// Phase 01 skeleton: shows that the SPA is served and that /api reaches the backend.
// The real UI is built in Phase 06.
export function App() {
  const [backend, setBackend] = useState<BackendState>("checking");
  const [sonarUrl, setSonarUrl] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/health", { signal: controller.signal, cache: "no-store" })
      .then((res) => setBackend(res.ok ? "ok" : "unavailable"))
      .catch(() => {
        if (!controller.signal.aborted) setBackend("unavailable");
      });
    fetch("/api/config", { signal: controller.signal, cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((config: { sonarqube_url?: unknown } | null) => setSonarUrl(sonarLink(config?.sonarqube_url)))
      .catch(() => setSonarUrl(null));
    return () => controller.abort();
  }, []);

  return (
    <main className="shell">
      <h1>DevSecOps Platform</h1>
      <p className="muted">Phase 01 — Docker Foundation. No analysis features yet.</p>
      <p>
        Backend: <span className={`status status-${backend}`}>{backend}</span>
      </p>
      {sonarUrl && (
        <p>
          <a href={sonarUrl} rel="noopener noreferrer">
            SonarQube (read-only, separate origin)
          </a>
        </p>
      )}
    </main>
  );
}
