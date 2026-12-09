# Security Specification: Lost & Found Management (`lost_items`)

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. New items MUST start with `status == '보관중'` and MUST NOT contain `returnedAt`.
3. `createdAt` and `updatedAt` MUST equal `request.time` on creation.
4. Updates are strictly restricted to transitioning `status` from `'보관중'` to `'반환 완료'`, setting `returnedAt == request.time`, and updating `updatedAt == request.time`. Once `status == '반환 완료'`, the record is terminal and cannot be modified.
5. `ownerId`, `name`, `category`, `location`, and `createdAt` are immutable after creation.
6. All string fields enforce explicit `minLength` / `maxLength` bounds matching `firebase-blueprint.json`.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. **Unauthenticated Read/Write**: Read or create `/lost_items/item1` with `request.auth == null` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: Create with `email_verified: false` -> `PERMISSION_DENIED`.
3. **Cross-Owner List/Get**: User B attempts `get` or `list` without `where('ownerId', '==', uidB)` -> `PERMISSION_DENIED`.
4. **Owner Spoofing**: User A creates document with `ownerId: 'userB'` -> `PERMISSION_DENIED`.
5. **Initial Status Bypass**: User A creates document with `status: '반환 완료'` -> `PERMISSION_DENIED`.
6. **Shadow Field Injection on Create**: Create includes unexpected field `isAdmin: true` -> `PERMISSION_DENIED`.
7. **Client-Forged Timestamp**: Create sends client `Date` instead of `request.time` -> `PERMISSION_DENIED`.
8. **Oversized String Poisoning**: Create with `name` > 100 chars or `itemId` > 128 chars -> `PERMISSION_DENIED`.
9. **Invalid Document ID**: Create at `/lost_items/invalid$id` -> `PERMISSION_DENIED`.
10. **Immutable Field Tampering on Update**: Update modifies `name` or `ownerId` -> `PERMISSION_DENIED`.
11. **Terminal State Reversal**: Update item already in `'반환 완료'` back to `'보관중'` -> `PERMISSION_DENIED`.
12. **Shadow Field Injection on Update**: Update includes extra field `note: 'hacked'` -> `PERMISSION_DENIED`.
