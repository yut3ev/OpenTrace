# OpenTrace OSINT — Deployment & Cloud Architecture Audit (Phase 0)

> **Auditor:** Principal DevSecOps Architect  
> **Date:** 2026-11-29  

---

## 1. Production Deployment Topology

```mermaid
graph TD
    subgraph Client
        Browser[User Web Browser]
    end

    subgraph Vercel CDN
        VercelEdge[Vercel Global Edge Network]
        StaticSPA[React 18 Static Build /frontend/dist]
        VercelEdge --> StaticSPA
    end

    subgraph Render Cloud
        RenderLB[Render Load Balancer / Dynamic Port]
        FastAPIDocker[Docker Container: python:3.12-slim]
        ManagedPG[(Render Managed PostgreSQL 16)]
        RenderLB -->|Port $PORT| FastAPIDocker
        FastAPIDocker -->|SSL Required| ManagedPG
    end

    Browser -->|HTTPS Document / Assets| VercelEdge
    Browser -->|API Requests: VITE_API_BASE_URL| RenderLB
```

---

## 2. Configuration & Manifest Evaluation

### 2.1 Backend Dockerfile (`/Dockerfile`)
- **Base Image:** `python:3.12-slim` (minimal attack surface, ~180MB total image size).
- **Security:** Non-root execution (`USER appuser`, UID 10001).
- **Port:** Listens dynamically on `${PORT:-8000}` matching Render specifications.
- **Healthcheck:** Configured with 30s interval: `python -c "import urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{port}/health')"`

### 2.2 Render Manifest (`/render.yaml`)
- **Plan:** Free tier (`plan: free`, Oregon region).
- **Service Type:** Web Docker service (`env: docker`).
- **Database:** Managed PostgreSQL (`opentrace-db`), connection string passed via `DATABASE_URL`.
- **Persistence Verification:** Render free web services do NOT support persistent disks. Storing data in SQLite inside the container would result in complete data loss on every restart or deploy. The current configuration correctly connects to Render's free managed PostgreSQL for persistent data.

### 2.3 Vercel Manifest (`/vercel.json` & `/frontend/vercel.json`)
- **Build Command:** `cd frontend && npm install && npm run build`
- **Output Directory:** `frontend/dist`
- **Rewrites:** SPA fallback `{"source": "/(.*)", "destination": "/index.html"}`.
- **Security Headers:** Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-XSS-Protection: 1; mode=block`, `Referrer-Policy: strict-origin-when-cross-origin`.

---

## 3. Deployment Hazards & Gaps Identified

1. **Vercel API URL Injection:** If `VITE_API_BASE_URL` is not supplied during Vercel build time, API requests default to the frontend domain and are rewritten to `index.html`.
2. **CORS Configuration:** `render.yaml` configures `OPENTRACE_CORS_ORIGINS` to `https://opentrace.vercel.app,http://localhost:5173,http://localhost:3000`. Deployers using custom Vercel preview domains must supply `OPENTRACE_CORS_ORIGIN_REGEX` safely.
3. **Cold-Start Latency:** Render free tier spins down containers after 15 minutes of inactivity. First requests after spin-down may take ~45-50 seconds.
