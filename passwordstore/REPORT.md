# PasswordStore — Security Audit Report

**Auditor:** Bores (independent)
**Date:** 11 Jun 2026
**Commit reviewed:** `2e8f05067b8...` (Cyfrin First Flight #1)
**Scope:** `src/PasswordStore.sol` (41 SLOC)
**Methodology:** manual review + Foundry PoCs
**Tools:** `forge`, `cast`, `slither`

---

## 1. Executive Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| **High** | **2** |
| Medium | 0 |
| Low | 1 |
| Informational | 2 |

The contract's two stated security properties — *"only the owner can read the password"* and *"only the owner can change the password"* — are **both fully broken**. Anyone with an Ethereum node can read the stored password from public storage, and any address can overwrite it.

The contract should not be deployed for its intended use case. A different design is required (off-chain commitment + on-chain hash, or a key-derivation scheme; see §4).

---

## 2. Findings

### [H-01] Password stored in plain on-chain storage is world-readable

**Severity:** High
**Likelihood:** High (any RPC reader can do it)
**Impact:** High (full compromise of the only secret the contract is meant to protect)
**Affected:** `PasswordStore.sol#L14`, `PasswordStore.sol#L26-L29`

#### Description

`s_password` is declared `private`. In Solidity, `private` only restricts *Solidity-level* access from other contracts — it has **no effect on on-chain visibility**. All contract storage is publicly readable via `eth_getStorageAt`.

```solidity
14:    string private s_password;
```

The owner's password is therefore visible to anyone running an Ethereum node, indexer, or block explorer.

#### Proof of Concept

```solidity
function test_H01_passwordIsPubliclyReadableViaStorage() public {
    // s_owner @ slot 0, s_password (string) @ slot 1
    bytes32 raw = vm.load(address(store), bytes32(uint256(1)));

    uint256 len = uint256(raw) & 0xff;       // short-string: low byte = length * 2
    len = len / 2;

    bytes memory out = new bytes(len);
    for (uint256 i; i < len; i++) {
        out[i] = bytes32(raw)[i];
    }
    string memory recovered = string(out);

    assertEq(recovered, "CorrectHorseBatteryStaple");
    emit log_string(recovered);              // -> "CorrectHorseBatteryStaple"
}
```

Equivalent off-chain command on a live deployment:

```bash
cast storage <PasswordStore> 1 --rpc-url $RPC
# 0x436f727265637448...19  (raw bytes + length byte)
```

Result: `0x436f7272656374486f727365426174746572795374... ` decodes to `CorrectHorseBatteryStaple`.

#### Recommendation

The contract cannot keep a plaintext secret on-chain. Choose one:

1. **Hash-only on-chain** — store `keccak256(password)` and let the owner prove possession off-chain.
2. **User-side encryption** — encrypt the password client-side with a key derived from the user's signature and store only the ciphertext. The contract never sees the plaintext.
3. **Drop the contract** — for password storage, a non-blockchain solution (password manager) is the correct tool.

---

### [H-02] `setPassword()` is missing access control — anyone can overwrite

**Severity:** High
**Likelihood:** High (no preconditions)
**Impact:** High (denial of service against owner; further chained attacks if other contracts read this state)
**Affected:** `PasswordStore.sol#L26-L29`

#### Description

The NatSpec on `setPassword()` says *"This function allows only the owner to set a new password"*, but the implementation contains **no access check**.

```solidity
26:    function setPassword(string memory newPassword) external {
27:        s_password = newPassword;
28:        emit SetNewPassword();
29:    }
```

Any externally-owned account or contract can call `setPassword()` and overwrite the stored value.

#### Proof of Concept

```solidity
function test_H02_anyoneCanSetPassword() public {
    vm.prank(attacker);
    store.setPassword("HACKED_BY_ATTACKER");

    vm.prank(owner);
    string memory current = store.getPassword();
    assertEq(current, "HACKED_BY_ATTACKER");   // PASSES
}
```

#### Recommendation

Add an explicit owner check (mirror the pattern already used in `getPassword()`):

```diff
 function setPassword(string memory newPassword) external {
+    if (msg.sender != s_owner) {
+        revert PasswordStore__NotOwner();
+    }
     s_password = newPassword;
     emit SetNewPassword();
 }
```

---

### [L-01] `SetNewPassword` event leaks no useful information

**Severity:** Low

The event has no parameters, so off-chain observers cannot tell *who* changed the password or *when* relative to a multi-call transaction. Combined with H-02, this makes incident attribution impossible.

#### Recommendation

```solidity
event SetNewPassword(address indexed setter, uint256 timestamp);
```

(Once H-02 is fixed, `setter` will always be the owner; the event then becomes a useful audit log.)

---

### [I-01] NatSpec on `getPassword()` references a non-existent parameter

`getPassword()` takes no arguments, but the docblock says `@param newPassword The new password to set.`. Stale comment copy-pasted from `setPassword()`. Remove or correct.

### [I-02] Contract uses pinned compiler `0.8.18`

Pinning a single old patch is acceptable for a CTF target but unusual for production. Newer 0.8.x patches contain additional safety checks. Recommend `^0.8.20` for new deployments.

---

## 3. Root Cause Analysis

Both High-severity findings stem from the same misconception: **on-chain "private" ≠ confidential**. The `private` keyword controls Solidity inheritance and ABI exposure only; it has no bearing on whether storage values can be read off-chain.

A secondary gap is the **invariant-vs-implementation mismatch** — the docstring promises owner-only writes, but the code does not enforce it. Proper invariant testing (e.g. Foundry fuzz with `assume(msg.sender != owner)` reverting on write) would have caught H-02 immediately.

---

## 4. Suggested Redesign

If the user truly wants on-chain *proof* of a password without revealing it:

```solidity
contract PasswordCommitment {
    address private immutable i_owner;
    bytes32 private s_passwordHash;

    error NotOwner();

    constructor() { i_owner = msg.sender; }

    modifier onlyOwner() {
        if (msg.sender != i_owner) revert NotOwner();
        _;
    }

    function commitPassword(bytes32 passwordHash) external onlyOwner {
        s_passwordHash = passwordHash;
    }

    function verify(string calldata candidate) external view returns (bool) {
        return keccak256(abi.encodePacked(candidate)) == s_passwordHash;
    }
}
```

This eliminates H-01 entirely (only a hash is stored) and the `onlyOwner` modifier closes H-02.

---

## 5. Tooling Output

```
$ forge test -vv
Compiler run successful!

Ran 2 tests for test/PasswordStore.t.sol:PasswordStoreAuditTest
[PASS] test_H01_passwordIsPubliclyReadableViaStorage()
  Logs:
    CorrectHorseBatteryStaple
[PASS] test_H02_anyoneCanSetPassword()

Suite result: ok. 2 passed; 0 failed; 0 skipped
```

Both PoCs reproduce on the unmodified scope.

---

## 6. Disclosure

This audit targets a **public Cyfrin First Flight training repo** (`Cyfrin/3-passwordstore-audit`), a known-vulnerable contract maintained for educational use. No production deployment was tested, no live keys were touched, and no third-party data was accessed. All testing was performed in a local Foundry environment.
