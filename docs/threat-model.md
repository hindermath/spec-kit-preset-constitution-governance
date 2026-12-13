# Bedrohungsmodell / Threat Model

STRIDE-Basis: untrusted repository and parent text enters a privileged local
authoring workflow. Protected assets are the repository tree, Git index,
Home Runtime, credentials, parent rule integrity and published archives.

| Boundary | Threat | Control | Residual risk |
|---|---|---|---|
| Candidate to constitution pair | Tampering or traversal (CAPEC-126) | Exact SHA-256, fixed targets, no shell interpolation | Concurrency and filesystem races require further native review |
| Parent file to child rules | Spoofed provenance (CAPEC-151) | Operator-selected Level-0 checkout and workspace root, exact registry path and Git top-level, parent commit and byte hash | Remote names are mutable local metadata; operator selection and semantic review require human judgment |
| Installed preset to constitution | Omitted or substituted addendum (CAPEC-151) | Fail-closed manifest parsing, manifest and addendum hash binding, verbatim MUST-line checks | Unsupported YAML needs clarification; other normative language requires semantic review |
| Repository to host | Symlink escape (CAPEC-17) | Reject symlink targets and declared parents | Parent-directory swaps require stronger OS-level path handles |
| Process to source tree | Partial write or denial of service | Restricted temp files, lock, rollback, pre-read and aggregate size limits | A hard process crash may leave a lock or half-written pair |
| Provenance to Markdown | Comment breakout and injected rule text | Base64url-encoded canonical JSON marker with bound hashes | Semantic review of approved candidate still required |
| Package to installation | Supply-chain substitution | SHA-pinned actions, isolated read-only build, separately gated publish, ZIP hash, SBOM and attestation | GitHub availability and CI identity remain external |

Security review must validate every control against the exact release head.
This document states a threat model, not an assurance certificate.
