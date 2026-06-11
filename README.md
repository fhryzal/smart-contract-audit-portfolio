# Smart Contract Security Portfolio

**Auditor:** Bores
**Focus:** DeFi / ERC20 / ERC721 / Flash loans / Access control

---

## Audits

| # | Target | Scope | Findings | PoCs |
|---|---|---|---|---|
| 1 | PasswordStore (Cyfrin FF #1) | 41 SLOC | 2H / 1L / 2I | 2 |
| 2 | PuppyRaffle (Cyfrin FF #4) | 216 SLOC | 3H / 2M / 1L / 2I | 5 |

---

## Vulnerability Coverage

- Reentrancy (cross-function, refund pattern)
- Weak randomness (block.timestamp + block.difficulty / PREVRANDAO)
- Integer overflow (uint64 truncation, pre-0.8 Solidity)
- Missing access control
- On-chain storage privacy misconception
- Gas DoS (O(n²) loops)
- Ambiguous return values / off-by-one sentinel
- Locked ETH via strict balance equality

---

## Labs Completed

### Damn Vulnerable DeFi v4 — 16/16 (self-contained)

| Challenge | Vuln Class |
|---|---|
| Unstoppable | ERC4626 invariant break |
| Naive Receiver | ERC2771 forwarder + Multicall delegatecall |
| Truster | Arbitrary external call |
| Side Entrance | Flash-loan accounting |
| The Rewarder | Bitmap commit ordering |
| Selfie | Flash-loan governance hijack |
| Compromised | Leaked oracle keys + median manipulation |
| Puppet | Spot-price oracle (UniV1) |
| Puppet V2 | Spot-price oracle (UniV2) |
| Free Rider | Re-entrant payment + UniV2 flash-swap |
| Backdoor | Safe.setup delegatecall backdoor |
| Climber | Timelock execute-before-check + UUPS |
| ABI Smuggling | Hardcoded calldata offset |
| Wallet Mining | Storage collision + CREATE2 + Safe pre-sig |
| Shards | mulDivDown vs mulDivUp arithmetic asymmetry |
| Withdrawal | Bridge accounting underflow + operator priv |

### Ethernaut — 98/98 tests (40 levels)

All core levels including: Reentrancy, Privacy, King, Elevator, Vault,
GatekeeperOne/Two/Three, AlienCodex, PuzzleWallet, Switch, Stake, Impersonator.

---

## Tooling

- **Foundry** (forge, cast, anvil, chisel)
- **Slither** static analysis
- **Solidity** 0.7.x–0.8.x

---

## Next

- [ ] Submit to live Code4rena / Cantina contest
- [ ] Thunder Loan audit (Cyfrin FF #6)
- [ ] TSwap audit (Cyfrin FF #5)
