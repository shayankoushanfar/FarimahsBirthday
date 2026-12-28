# Security Specification — Birthday Mini-Game Leaderboard

## 1. Data Invariants
- Collection: `/leaderboard/{entryId}` stores only public, non-PII game scores (`name`, `score`, `level`, `createdAt`).
- Every entry ID must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
- No shadow fields allowed (`hasAll` + `hasOnly` enforced on `create`).
- `name` must be a non-whitespace string between 1 and 24 characters.
- `score` must be an integer between 1 and 9999.
- `level` must be an integer between 1 and 99.
- `createdAt` must equal the server timestamp (`request.time`).
- Entries are strictly immutable: `update` and `delete` are denied for all clients.
- `list` queries are capped at `limit <= 10` (Top 10 leaderboard only) and `score` must be within valid range `[1, 9999]`.
- Catch-all default deny blocks every other collection and path (including `/test/connection`).

## 2. "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Shadow field injection**: `{ "name": "Sara", "score": 50, "level": 4, "createdAt": "REQUEST_TIME", "isAdmin": true }`
2. **Empty name**: `{ "name": "", "score": 25, "level": 2, "createdAt": "REQUEST_TIME" }`
3. **Whitespace-only name**: `{ "name": "   ", "score": 25, "level": 2, "createdAt": "REQUEST_TIME" }`
4. **Oversized name (25+ chars)**: `{ "name": "AAAAAAAAAAAAAAAAAAAAAAAAA", "score": 25, "level": 2, "createdAt": "REQUEST_TIME" }`
5. **Negative score**: `{ "name": "Ali", "score": -10, "level": 1, "createdAt": "REQUEST_TIME" }`
6. **Zero score**: `{ "name": "Ali", "score": 0, "level": 1, "createdAt": "REQUEST_TIME" }`
7. **Unbounded score overflow**: `{ "name": "Hacker", "score": 9999999, "level": 1, "createdAt": "REQUEST_TIME" }`
8. **Float score type poisoning**: `{ "name": "Ali", "score": 21.5, "level": 2, "createdAt": "REQUEST_TIME" }`
9. **Invalid level (0 or 100+)**: `{ "name": "Ali", "score": 21, "level": 150, "createdAt": "REQUEST_TIME" }`
10. **Forged client timestamp**: `{ "name": "Ali", "score": 21, "level": 2, "createdAt": "2020-01-01T00:00:00Z" }`
11. **Missing required field (`level`)**: `{ "name": "Ali", "score": 21, "createdAt": "REQUEST_TIME" }`
12. **Overwrite/Delete existing entry**: `updateDoc` or `deleteDoc` on `/leaderboard/{existingId}`
13. **Poisoned document ID**: `setDoc` to `/leaderboard/<150-char string or spaces>`
14. **Unbounded list scrape**: `getDocs(query(collection(db, 'leaderboard'), limit(500)))`
