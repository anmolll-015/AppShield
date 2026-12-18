# Threat Model and Attack Surface
Assets: uploaded APK bytes, analysis report, server availability and user privacy.
Trust boundaries: browser-to-API upload; untrusted archive-to-parser; report-to-browser.
Entry points: `POST /api/scan`, uploaded ZIP entries, manifest and DEX bytes.
Threat actors: accidental uploaders, malicious sample authors, local users.
STRIDE: spoofed extensions; malformed archive tampering; report traceability; disclosure of private samples; archive resource exhaustion; privilege escalation through unintended execution.
Controls: signature-based ZIP validation, upload and archive limits, no extraction to disk, no execution, bounded manifest size, non-root container, read-only filesystem.
Limitations: no dynamic behavior, certificate trust validation, full binary AXML parsing, native library analysis, obfuscation handling, or cloud reputation.
False positives: a permission or string may be legitimate. False negatives: obfuscation, encryption, reflection, native code and unseen indicators evade the small ruleset. Always review findings in context.
