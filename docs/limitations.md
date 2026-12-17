# Limitations & Responsible Disclosure — WEB-VIGILANTE AI

1. **Lexical/Structural Scope**: The current classifier evaluates 26 features extracted strictly from the URL string. It does not inspect webpage HTML/DOM content, JavaScript behavior, TLS certificate chains, DNS records, or domain WHOIS registration age.
2. **HTTPS Is Not Proof of Safety**: Phishing campaigns routinely obtain valid TLS certificates. While `is_https` is included as a signal, the system explicitly avoids marking HTTPS URLs as safe based on protocol alone.
3. **Starter Dataset Coverage**: Out-of-the-box training uses `dataset/sample_urls.csv` (292 curated URLs) so the application runs immediately without external downloads. For production or large-scale academic evaluation, train on a larger real-world dataset (`dataset/urls.csv`—see `dataset/README.md`).
4. **Shortened URLs**: URL shorteners (`bit.ly`, `tinyurl.com`, etc.) mask their final target. The extension flags shorteners as elevated-risk indicators rather than silently resolving redirects server-side.
5. **Advisory Classification**: Predictions are probability-based (`risk_score` 0–100 and `confidence`). Web-Vigilante AI informs the user and never silently blocks navigation solely on an ML score.
6. **Local Backend Dependency**: When the local FastAPI backend is stopped, the extension accurately reports `Backend Disconnected` instead of returning a false `SAFE` status.
