# Results for the 3161-sample corpus

This directory collects the available TOMWare results associated with the corpus of **3161 samples**: **2000 benign executables** and **1161 malware samples**.

The protocol freeze contains **3133** SHA-256 hashes: 1972 benign and 1161 malware. The other 28 samples in the 3161-sample index are benign samples outside that freeze.

## Result coverage

`corpus/samples_3161_index.csv` lists all 3161 samples. Its `execution_result_status` column refers to the consolidated execution summary of scientific protocol `3.2.0-scientific`.

`corpus/samples_3161_result_coverage.csv` repeats that index and adds:

- `available_result_sources`: every result source in this repository that identifies the sample.
- `any_result_evidence`: `yes` when at least one of those sources identifies the sample.

| Result evidence | Benign | Malware | Total |
|---|---:|---:|---:|
| Samples in the corpus | 2000 | 1161 | 3161 |
| Consolidated scientific execution summary | 37 | 911 | 948 |
| Any available result source, including earlier campaigns and oracle runs | 87 | 928 | 1015 |
| No execution result available in this repository | 1913 | 233 | 2146 |

The scientific execution summary covers 948 samples in four strata:

| Protocol stratum | Samples |
|---|---:|
| E4_v2_pre_kuser_25s | 719 |
| E5_v3_adaptive | 223 |
| E5b_v3_p0 | 3 |
| E6_v3_scientific | 3 |

Another 67 samples have result records from the earlier `corpus_aligned_10k` campaign, the pilot study, or oracle runs, and are absent from the scientific execution summary. These records are identified separately in the coverage table.

## Files

| Path | Contents |
|---|---|
| `corpus/samples_3161_index.csv` | Index of all 3161 samples, with category, source file, size, freeze membership, and scientific execution status |
| `corpus/samples_3161_result_coverage.csv` | The same 3161 samples, with the result sources available for each sample |
| `corpus/freeze_3133_hashes.csv` | The 3133 SHA-256 hashes in the protocol freeze |
| `protocol/protocol_freeze_3.2.0-scientific.json` | Frozen scientific protocol 3.2.0 |
| `protocol/scientific_summary.json` | Consolidated summary by protocol stratum |
| `sample-stratum-2026-12-18/extra/experimental_results/processed/execution_summary.csv` | Per-sample scientific execution results for 948 samples |
| `sample-stratum-2026-12-18/extra/experimental_results/processed/` | Countermeasure results, experiment failures, forensic evidence, and taxonomy coverage |
| `sample-stratum-2026-12-18/corpus_strata/` | Result archives from the sample-stratum experiments of 2026-12-18 |
| `sample-stratum-2026-12-18/audits/` and `sample-stratum-2026-12-18/manifests/` | Audits and manifests for those experiments |
| `sample-stratum-2026-12-18/extra/experiment_results/` | Copies of campaign, corpus, and oracle results |

Earlier campaign and oracle results are also stored under `experiment/results/campaign/` and `experiment/results/oracles/`. Individual reports for 17 benign samples and 14 malware samples are under `experiment/results/corpus/`.

## Separate DikeDataset results

`sample-stratum-2026-12-18/corpus_strata/dike_full/` contains 1426 result archives: 968 benign and 458 malware. These archives belong to DikeDataset. Their sample identifiers do not match the 3161-sample corpus, so they are kept as a separate result set and are not counted in the coverage above. The DikeDataset manifest lists 9952 samples: 982 benign and 8970 malware.

## Results that are not available here

The individual raw R1/R2 logs for the full freeze of 3133 executables are not present on the machine used to assemble this directory. Their last recorded location, on 2026-12-18, was `C:\Users\laert\TOMWare\vm_results\corpus_isolated` on the host named Malware.

Those missing logs include the individual JSON files, Pin and TOMWare logs, events, counters, timings, return codes, exit classification, and configuration of each execution.

The cloud archive `TOMWare_article_tables_N3133_csv.zip` is stored in Google Drive as an online-only file and could not be read. Its contents are therefore not included.

No missing execution result has been estimated or reconstructed. Samples without an available result remain marked as unavailable.
