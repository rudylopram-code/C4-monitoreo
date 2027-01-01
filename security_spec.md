# Security Specification — C4 Tactical Hub (Zero-API)

## Data Invariants
1. All writes require a verified Firebase Auth user (`request.auth != null && request.auth.token.email_verified == true`).
2. Every operational document and `c4_accounts` document carries an immutable `ownerId` strictly equal to `request.auth.uid` on create.
3. No plaintext passwords are ever stored in Firestore; `c4_accounts` stores only a random `salt` and 64-char hex SHA-256 `passwordHash`.
4. All `list` queries enforce `resource.data.ownerId == request.auth.uid || isAdmin()` at the rule layer.
5. `bitacora` documents are append-only (no client `update` allowed).
6. All `createdAt` / `updatedAt` timestamps must strictly equal `request.time`.
7. All document IDs match `^[a-zA-Z0-9_\-]+$` and are `<= 128` characters.
8. Every string and list has an explicit `.size()` bound.
9. `users/{userId}` forbids self-assigned admin privileges (`role == 'operator'` only on client create).
10. Images are stored in local browser storage rather than inside Firestore documents (1MB doc limit).

## Dirty Dozen Adversarial Payloads (must return PERMISSION_DENIED)
1. **Unauthenticated read/write** to `/despachos/DSP-001` (no `request.auth`).
2. **Unverified email spoof** claiming `email: "rudylopram@gmail.com"` with `email_verified: false`.
3. **Shadow field injection** on `/clientes/cli_1` adding `{ isVerified: true }`.
4. **Owner spoofing** on `/c4_accounts/acc_1` setting `ownerId: "victim_uid"`.
5. **Plaintext / weak password hash** on `/c4_accounts/acc_1` with `passwordHash: "c4-2026"`.
6. **Privilege escalation** on `/users/{uid}` setting `role: "admin"`.
7. **Cross-user read** on `/c4_accounts/other_acc` owned by another user.
8. **Blanket list scraping** on `/despachos` without `where('ownerId', '==', uid)`.
9. **ID poisoning** on `/clientes/${"a".repeat(200)}`.
10. **Audit log tampering** attempting `update` on `/bitacora/log_1`.
11. **Fake client timestamp** on `/paradas/par_1` setting `createdAt: "2020-01-01T00:00:00Z"`.
12. **Oversized payload** on `/forense/ev_1` with `descripcion` of length 5000.
