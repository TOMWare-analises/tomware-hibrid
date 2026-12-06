# Security

TOMWare.M is a research pintool. It does **not** ship malware payloads. Risk comes from **samples** you run under Pin.

## Mandatory lab rules

1. **Isolated VM** for infected / unknown samples; restore a clean snapshot after each run.  
2. **No network** (or Host-only) while infected samples execute.  
3. Disable shared folders / clipboard during malware runs; re-enable only to copy logs **before** restore.  
4. Do **not** execute `samples/infected/` on a networked host.  
5. Benign oracles under `experiment/apps/oracles/` may run on the host for install checks.

## AMSI / AV vs anti-DBI

**AMSI, Windows Defender, and third-party AV are out of anti-DBI scope.**

- The 19-leaf taxonomy measures Pin transparency / overhead under TOMWare policy.  
- AV or AMSI killing a process is an **external** interference channel — annotate it; do not score it as one of the 19 techniques.  
- Paper / CTA protocols that disable AV do so for measurement hygiene, not because TOMWare claims to bypass AV.

## Legal

Samples and instructions are for **academic** use in a controlled environment. Authors are not liable for misuse.
