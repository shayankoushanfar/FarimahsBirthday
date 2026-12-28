# Security Specification — Birthday Mini-Game Leaderboard

## 1. Data Invariants
- Collection: `/leaderboard/{entryId}` stores only public, non-PII game scores (`name`, `score`, `level`, `createdAt`).
- Every entry ID must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
- No shadow fields allowed (`hasAll` + `hasOnly` enforced on `create`).
- `name` must be a non-whitespace string between 1 and 24 characters.
- `score` must be an integer between 1 and 9999.
- `level` must be an integer between 1 and 99.
- `createdAt` must equal the server timestamp (`request.time`).
- Entries allow monotonic high-score updates only (`incoming().score > existing().score`); `delete` is denied for all clients.
- `list` queries are capped at `limit <= 10` (Top 10 leaderboard only) and `score` must be within valid range `[1, 9999]`.
- Shared counter `/stats/hearts` stores only non-PII `count` (`int`, `1..100000000`) and `updatedAt` (`request.time`).
- `/stats/hearts` allows `get` only on exact doc ID `'hearts'`, denies `list` and `delete`, caps `create` at `1..50`, and enforces strictly increasing `update` capped at `+50` per write.
- Collection `/messages/{messageId}` stores only non-PII `name` (`1..24` chars), `message` (`1..280` chars), and `createdAt` (`request.time`), append-only (`update`/`delete` denied), `list` capped at `limit <= 30`.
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
12. **Score downgrade / delete**: lower `score` update or `deleteDoc` on `/leaderboard/{existingId}`
13. **Poisoned document ID**: `setDoc` to `/leaderboard/<150-char string or spaces>`
14. **Unbounded list scrape**: `getDocs(query(collection(db, 'leaderboard'), limit(500)))`
15. **Heart counter reset/decrement**: `updateDoc('/stats/hearts', { count: 0, updatedAt: serverTimestamp() })`
16. **Heart counter spoof spike**: `updateDoc('/stats/hearts', { count: increment(5000), updatedAt: serverTimestamp() })`
17. **Arbitrary stats doc**: `setDoc('/stats/other', { count: 1, updatedAt: serverTimestamp() })`
18. **Stats list or delete**: `getDocs(collection(db, 'stats'))` or `deleteDoc('/stats/hearts')`
19. **Oversized message (281+ chars)**: `{ "name": "Mina", "message": "A".repeat(300), "createdAt": "REQUEST_TIME" }`
20. **Message update/delete or unbounded list**: `updateDoc`/`deleteDoc` on `/messages/{id}` or `limit(100)` query
