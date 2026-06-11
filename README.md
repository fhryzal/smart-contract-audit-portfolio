# Smart Contract Security Portfolio

**Auditor:** Bores
**Focus:** DeFi / ERC20 / ERC721 / AMM / Flash loans / Access control / UUPS upgrades

---

## Audits

| # | Target | Scope | Findings | PoCs | Report |
|---|---|---|---|---|---|
| 1 | PasswordStore (Cyfrin FF #1) | 41 SLOC | 2H / 1L / 2I | 2 | [REPORT.md](passwordstore/REPORT.md) |
| 2 | PuppyRaffle (Cyfrin FF #4) | 216 SLOC | 3H / 2M / 1L / 2I | 5 | [REPORT.md](puppy-raffle/REPORT.md) |
| 3 | ThunderLoan (Cyfrin FF #6) | 755 SLOC | 3H / 1M / 1L / 1I | 3 | [REPORT.md](thunder-loan/REPORT.md) |
| 4 | TSwap (Cyfrin FF #5) | 542 SLOC | 2H / 1M / 2L / 2I | 3 | [REPORT.md](tswap/REPORT.md) |

**Total: 10H / 4M / 5L / 7I across 1,554 SLOC — 13 working PoCs**

---

## Vulnerability Coverage

- Reentrancy (cross-function, refund pattern)
- Weak / predictable randomness (block.timestamp + PREVRANDAO)
- Integer overflow (uint64 truncation, pre-0.8 Solidity)
- Missing access control
- On-chain storage privacy misconception
- Gas DoS (O(n²) loops)
- Ambiguous return values
- Locked ETH via strict balance equality
- AMM invariant break (x*y=k violation)
- Wrong function parameter (swapExactOutput vs swapExactInput)
- Fee formula error (10× overcharge)
- Flash loan fee bypass via deposit() ordering
- Exchange rate manipulation (CEI violation)
- UUPS storage collision on upgrade
- Spot price oracle manipulation
- Missing deadline modifier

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

All core levels: Reentrancy, Privacy, King, Elevator, Vault,
GatekeeperOne/Two/Three, AlienCodex, PuzzleWallet, Switch, Stake, Impersonator.

---

## Tooling

- Foundry (forge, cast, anvil, chisel)
- Slither static analysis
- Solidity 0.7.x–0.8.x

---

## Next Steps

- [ ] Submit to live Code4rena / Cantina contest
- [ ] Immunefi small-scope program recon
