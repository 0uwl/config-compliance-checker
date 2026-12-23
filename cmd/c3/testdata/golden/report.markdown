## C3 compliance report

| Device | Status | Score | Violations |
|---|---|---|---|
| `testdata/configs/telnet.cfg` | ❌ critical | 0 | 4 |
| `testdata/configs/clean.cfg` | ✅ ok | 100 | 0 |

<details><summary><code>testdata/configs/telnet.cfg</code>: 4 violation(s)</summary>

- ⚠️ **aaa-model** line 1: An AAA model must be defined (hostname MISSING_AAA)
- ⚠️ **unused_vlan** line 1: A VLAN for unused interfaces must be defined (hostname MISSING_AAA)
- ⚠️ **exec-timeout** line 5: VTYs should have a timout defined for 9 minutes and 59 seconds (line vty 0 15)
- ❌ **no-telnet** line 6: Telnet must not be used. Use SSH instead (line vty 0 15)

</details>
