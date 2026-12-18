# GitHub publishing checklist
```bash
git init
git add .
git commit -m "feat: add AppShield APK static analysis MVP"
git branch -M main
git remote add origin https://github.com/USERNAME/APPSHIELD.git
git push -u origin main
```
Suggested description: "Local-first Android APK static security triage dashboard."
Topics: android-security, apk-analysis, mobile-security, cybersecurity, fastapi, static-analysis, python.
Resume bullets:
- Built a local-first Android APK static triage tool with permission and DEX indicator analysis.
- Implemented a responsive security dashboard, FastAPI upload endpoint, risk scoring and SHA-256 reporting.
- Added archive safety limits, automated tests, Docker hardening and GitHub Actions CI.
LinkedIn draft: "I built AppShield, an educational Android APK security triage project. It inspects package structure, readable permissions and selected code indicators, then presents a risk report in a responsive dashboard. The project emphasizes safe static analysis, honest limitations, testing and reproducible local deployment."
