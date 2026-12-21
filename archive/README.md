# ZIP packages — samples and results

This folder stores, as ZIP files, material that is **already in this checkout**. Extraction is intended for Windows.

The infected sample ZIPs remain password-protected. The password is in `samples\infected\password.txt`. Do not run these files outside the isolated VM.

## What is here

| File | Contents |
|------|----------|
| `samples/benign-17-jcvht.zip` | 17 benign `.exe` files from the JCVHT package, the same files as in `samples/benign/` |
| `samples/infected-jcvht-part1.zip` | 2 infected ZIPs, the largest ones |
| `samples/infected-jcvht-part2.zip` | the other 13 infected ZIPs and `password.txt` |
| `results/jcvht-corpus-17-14.zip` | tables and PDFs from `experiment/results/corpus/` (17 benign + 14 infected), in English |
| `results/oracles.zip` | `experiment/results/oracles/`, in English |
| `results/campaign-9000.zip` | `experiment/results/campaign/`, in English |
| `results/sample-stratum-2026-12-18.zip` | sample stratum copied from the host named Malware on 2026-12-18, in English. It does **not** include the individual raw logs of the N=3133 freeze or the SPEC ladder |
| `corpus/freeze_3133_hashes.csv` | 3133 SHA-256 hashes from the freeze (1972 benign + 1161 malware). Hash list only |
| `SHA256SUMS.txt` | SHA-256 of each file in this folder |

The `samples/` and `experiment/results/` folders remain in the repository because the scripts read those paths. The ZIPs are the organized copy of the same material.

## Results for the 3161-sample corpus

The index of all **3161 samples**, the frozen protocol, the coverage table, and the available execution results are in [`experiment/results/corpus-3161/`](../experiment/results/corpus-3161/README.md).

The consolidated scientific execution summary covers **948** samples. Including earlier campaign and oracle results, **1015** of the 3161 samples have at least one available result record.

## What is not yet in this checkout

The individual raw results of the N=3133 freeze were last recorded on the host named Malware, in `C:\Users\laert\TOMWare\vm_results\corpus_isolated` (3251 ZIPs, last written on 2026-12-15). Those files are not available on the machine used to assemble this repository. The binaries of all 3161 samples in the corpus design are also not in this checkout. These files were not invented or replaced by the stratum of 2026-12-18.

## Extract on Windows

At the repository root, in PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path .\archive\extracted | Out-Null
Expand-Archive -Force .\archive\samples\benign-17-jcvht.zip .\archive\extracted\benign
Expand-Archive -Force .\archive\results\jcvht-corpus-17-14.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\oracles.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\campaign-9000.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\sample-stratum-2026-12-18.zip .\archive\extracted\sample-stratum
```

The two infected volumes:

```powershell
Expand-Archive -Force .\archive\samples\infected-jcvht-part1.zip .\archive\extracted\infected-pack
Expand-Archive -Force .\archive\samples\infected-jcvht-part2.zip .\archive\extracted\infected-pack
```

Each inner `.zip` remains protected. In the VM, with no network, extract it with 7-Zip and the password from `password.txt`.

Check a hash:

```powershell
Get-FileHash .\archive\results\oracles.zip -Algorithm SHA256
```

The value must match the corresponding line in `archive\SHA256SUMS.txt`.
