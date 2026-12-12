# Bedrohungsmodell / Threat Model

STRIDE-Basis: untrusted repository and parent text enters a privileged local
authoring workflow. Protected assets are the repository tree, Git index,
Home Runtime, credentials, parent rule integrity and published archives.

| Boundary | Threat | Control | Residual risk |
|---|---|---|---|
| Candidate to constitution pair | Tampering or traversal (CAPEC-126) | Exact SHA-256, fixed targets, no shell interpolation | Concurrency and filesystem races require further native review |
| Parent file to child rules | Spoofed provenance (CAPEC-151) | Explicit path, commit and byte hash | Semantic parent-rule conflict requires human review |
| Repository to host | Symlink escape (CAPEC-17) | Reject symlink targets and declared parents | Parent-directory swaps require stronger OS-level path handles |
| Process to source tree | Partial write or denial of service | Restricted temp files, lock, rollback | A hard process crash may leave a lock or half-written pair |
| Package to installation | Supply-chain substitution | Immutable tag, ZIP hash and file comparison | GitHub availability and CI identity remain external |

Security review must validate every control against the exact release head.
This document states a threat model, not an assurance certificate.
