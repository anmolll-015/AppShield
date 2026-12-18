# Demo day guide
## Ten-minute checklist
- Install dependencies or build the Docker image in advance.
- Generate the harmless synthetic fixture with `python scripts/make_sample.py`.
- Start the server and confirm `/api/health` returns `{"status":"ok"}`.
- Open dashboard at 100% zoom; keep terminal ready.
- Use only synthetic or authorized APK samples.
## Five-to-seven-minute script
1. (0:00–1:00) Introduce the risk: users cannot easily judge requested capabilities from an APK file.
2. (1:00–2:00) Show dashboard and explain static-only, non-executing analysis.
3. (2:00–3:30) Upload `data/samples/synthetic-demo.apk`; inspect findings and permission list.
4. (3:30–4:30) Explain SHA-256 and heuristic score; discuss false positives.
5. (4:30–5:30) Show API docs and health endpoint.
6. (5:30–7:00) Explain binary manifest limitations, roadmap and ethical use.
## Backup
If the UI fails, run `pytest -q` and show JSON response using curl. If network is unavailable, local operation still works after dependencies are installed.
## Evaluator Q&A
- Is this antivirus? No; it is a lightweight static triage prototype.
- Does it run the APK? Never. It only reads archive bytes.
- Why static analysis? Safe, fast pre-install inspection; dynamic analysis requires an isolated sandbox.
- How are scores calculated? Severity-weighted matched indicators, capped at 100.
- Can it parse every Android manifest? No; binary AXML parsing is an explicit future enhancement.
- What causes false positives? Legitimate apps may request sensitive permissions or contain common API strings.
- What can evade it? Obfuscation, encryption, reflection, native code and novel indicators.
- How to scale? Queue uploads, isolate workers, store hashes/reports, add rule packs and rate limits.
- Is user privacy protected? Demo is local-first; avoid public exposure and do not upload confidential samples to untrusted services.
- Is it production ready? No; it is a defensive educational MVP requiring security review before deployment.
