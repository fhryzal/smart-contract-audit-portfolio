# Smart Contract Security Portfolio

**Auditor:** Bores
**Specialization:** DeFi / AMM / Flash loans / Upgradeable proxies / ERC standards

---

## Audits

| # | Protocol | Type | Scope | Findings | PoCs |
|---|---|---|---|---|---|
| 1 | [PasswordStore](passwordstore/REPORT.md) | Access control / Storage | 41 SLOC | 2H / 1L / 2I | 2 |
| 2 | [PuppyRaffle](puppy-raffle/REPORT.md) | ERC721 / Raffle | 216 SLOC | 3H / 2M / 1L / 2I | 5 |
| 3 | [ThunderLoan](thunder-loan/REPORT.md) | Flash loan / UUPS | 755 SLOC | 3H / 1M / 1L / 1I | 3 |
| 4 | [TSwap](tswap/REPORT.md) | AMM / Uniswap V1 | 542 SLOC | 2H / 1M / 2L / 2I | 3 |

**Total — 10 High / 4 Medium / 5 Low / 7 Informational across 1,554 SLOC — 13 verified PoCs**

---

## Vulnerability Classes Covered

**Access & Authorization**
- Missing access control (`setPassword` world-writable)
- Storage slot visibility misconception (`private` != confidential)

**Reentrancy**
- Cross-function reentrancy via ETH callback (`refund()` pattern)

**Arithmetic**
- `uint64` truncation / overflow (pre-0.8 Solidity)
- AMM fee formula error (10× overcharge on `swapExactOutput`)
- Wrong parameter passed to swap function

**Randomness**
- Weak on-chain RNG (`block.timestamp` + `block.difficulty`)

**Flash Loan**
- CEI violation — exchange rate updated before token transfer
- Repayment bypass via `deposit()` instead of `repay()`
- AMM invariant break via bonus mechanic (`x*y=k` violation)

**Protocol Design**
- O(n²) duplicate check — gas DoS
- Ambiguous sentinel return value
- Spot-price oracle manipulation
- Locked ETH via strict balance equality check

**Upgradeable Contracts**
- UUPS storage collision corrupts fee slot on upgrade

---

## CTF / Lab Track

### Damn Vulnerable DeFi v4 — 16 / 16

| Challenge | Vulnerability Class |
|---|---|
| Unstoppable | ERC4626 invariant break |
| Naive Receiver | ERC2771 + Multicall delegatecall |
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

### Ethernaut — 98 / 98 tests (40 levels)

Reentrancy, Privacy, King, Elevator, Vault, GatekeeperOne/Two/Three, AlienCodex, PuzzleWallet, Switch, Stake, Impersonator, and all core levels.

---

## Tooling

- **Foundry** — forge, cast, anvil, chisel
- **Slither** — static analysis
- **Solidity** — 0.7.x and 0.8.x
