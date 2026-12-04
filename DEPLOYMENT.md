# XRECON Web 2.0

Private-access website intelligence console powered by a dependency-free Python backend and browser UI. This is an original XRecon-style implementation, not the original xRec0n project.

## Deploy

This branch holds the web application without replacing the original CLI on main.

Docker deployment: build from Dockerfile; set PORT=8765 (or Render's assigned PORT), HOST=0.0.0.0, and XRECON_ACCESS_KEY to a long random token. For Render, use a free Web Service (Docker) pointing to branch xrecon-web-v2, or sync render.yaml as a Blueprint.

The public login page accepts the XRECON_ACCESS_KEY configured in the service's Environment settings. Do not store the key in GitHub.

Features: limited public domain DNS/IP reconnaissance; TLS certificate inspection; HTTP header/security posture; homepage links and controlled same-host page crawling; robots.txt, sitemap.xml, security.txt; history with SQLite; JSON/CSV/print exports.

The free Render plan has ephemeral filesystem storage: saved scan reports can disappear on restart or redeploy. Long-term storage needs a persistent database. Public scanning is limited and requires an access key. Respect ownership, permitted testing, and site policies.
