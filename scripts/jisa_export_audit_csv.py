#!/usr/bin/env python3
"""Export the JISA scientific audit as CSV tables.

Reads the existing extract and audit CSVs. Writes only audit outputs.
Does not execute samples and does not modify original campaign results.
"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

OUT = Path(r"C:\Users\laert\TOMWare\docs\manuscripts\jisa_scientific_audit")
WORK = OUT / "_work"
MANIFEST = Path(r"C:\Users\laert\TOMWare-SPEC2006\experiments\dike_pilot\dike_full_manifest.csv")
MISSING = Path(r"C:\Users\laert\TOMWare-SPEC2006\results\audits\dike_full_missing_zips.csv")

TOOL_X64 = "F06BCC27645757F8C223057C22838110DCD0C738332EB6850235F2736939C1E5"
TOOL_X86 = "D8EA43EA009E284F017948C52489CB9EEB2AE07CA12CA7A937DFBF0802C89A4C"
PIN = "920A730ABAC4E30D13F2ED75C92F0538FB53FD85273C40B64991A89DCE0BB819"


def load(path: Path):
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: ("NA" if row.get(k) in (None, "") else row.get(k)) for k in fields})


def main() -> None:
    zips = load(WORK / "zip_extract.csv")
    ds = load(WORK / "dataset_files.csv")
    man = list(csv.DictReader(MANIFEST.open(encoding="utf-8", newline="")))
    stats = json.loads((WORK / "stats_summary.json").read_text(encoding="utf-8"))
    zip_by = {(r["category"], r["label"]): r for r in zips}
    ds_by = {(r["category_folder"], r["label16"]): r for r in ds}

    n_zip = len(zips)
    n_man = len(man)
    n_ds = len(ds)
    missing_n = n_man - n_zip

    # ----- missing 277 -----
    missing_rows = []
    for i, m in enumerate(man, 1):
        if (m["category"], m["label"]) in zip_by:
            continue
        d = ds_by.get((m["category"], m["label"]), {})
        arch = d.get("arch", "NA")
        if arch == "NOT_PE":
            kind = "hole_before_stop_non_mz"
            explanation = "arquivo .exe sem cabecalho MZ; o runner pula arquivo que nao comeca com MZ; log de falha especifico nao encontrado"
            submitted = "no"
            classification = "PARTIALLY_CONFIRMED"
        elif i >= 9691:
            kind = "tail_after_last_collected_index_9690"
            explanation = "indice posterior ao ultimo indice coletado 9690; closure registra parada em 9690/9952"
            submitted = "no"
            classification = "CONFIRMED"
        else:
            kind = "hole_before_stop_pe"
            explanation = "buraco antes da parada; causa contemporanea nao recuperada"
            submitted = "NA"
            classification = "NOT_AVAILABLE"
        missing_rows.append(
            {
                "manifest_index": i,
                "sample_id": m["label"],
                "sha256": d.get("sha256", "NA"),
                "category": m["category"],
                "extension": d.get("extension", "NA"),
                "arch_static": arch,
                "size_bytes": d.get("size_bytes", "NA"),
                "manifest_eligibility": m.get("eligibility", "NA"),
                "report_available": "no",
                "submitted_to_experiment": submitted,
                "absence_kind": kind,
                "historical_explanation": explanation,
                "classification": classification,
            }
        )
    write_csv(
        OUT / "missing_samples_277.csv",
        missing_rows,
        [
            "manifest_index",
            "sample_id",
            "sha256",
            "category",
            "extension",
            "arch_static",
            "size_bytes",
            "manifest_eligibility",
            "report_available",
            "submitted_to_experiment",
            "absence_kind",
            "historical_explanation",
            "classification",
        ],
    )

    # ----- dataset characterization -----
    exe = [r for r in ds if r["extension"] == ".exe"]
    char_rows = [
        row("2.1", "origem_oficial", "DikeDataset local README: PE and OLE labeled dataset; PE from Figshare 6635642; malicious OLE from MalwareBazaar; benign OLE from search", n_ds, "sample_downloads/benign/DikeDataset/README.md", "CONFIRMED"),
        row("2.2", "data_obtencao", "2026-12-11 recorded in sample_downloads/README_QUARANTINE.txt; dataset README creation date 2026-12-11", n_ds, "sample_downloads/README_QUARANTINE.txt", "CONFIRMED"),
        row("2.2", "versao_clone", "NA", n_ds, "clone commit not recorded", "NOT_AVAILABLE"),
        row("2.3", "arquivos_catalogados", str(n_ds), n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.3", "benignos_catalogados", str(sum(1 for r in ds if r["category_folder"] == "benign")), n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.3", "malware_catalogado", str(sum(1 for r in ds if r["category_folder"] == "malware")), n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.4", "inclusao", "all .exe in benign and malware folders; manifest why=dike_full_stratum_all_exe; eligibility=EXECUTABLE", n_man, "dike_full_manifest.csv", "CONFIRMED"),
        row("2.4", "exclusao", str(sum(1 for r in ds if r["extension"] == ".ole")) + " .ole files excluded from the executable manifest", n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.5", "manifesto_benigno", str(sum(1 for r in man if r["category"] == "benign")), n_man, "dike_full_manifest.csv", "CONFIRMED"),
        row("2.5", "manifesto_malware", str(sum(1 for r in man if r["category"] == "malware")), n_man, "dike_full_manifest.csv", "CONFIRMED"),
        row("2.5", "coletados_benigno", str(sum(1 for r in zips if r["category"] == "benign")), n_zip, "zip_extract.csv", "CONFIRMED"),
        row("2.5", "coletados_malware", str(sum(1 for r in zips if r["category"] == "malware")), n_zip, "zip_extract.csv", "CONFIRMED"),
        row("2.6", "arch_exe_malware_x86", str(sum(1 for r in exe if r["category_folder"] == "malware" and r["arch"] == "x86")), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "arch_exe_malware_x64", str(sum(1 for r in exe if r["category_folder"] == "malware" and r["arch"] == "x64")), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "arch_exe_benign_x64", str(sum(1 for r in exe if r["category_folder"] == "benign" and r["arch"] == "x64")), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "arch_exe_benign_x86", str(sum(1 for r in exe if r["category_folder"] == "benign" and r["arch"] == "x86")), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "arch_exe_benign_not_pe_or_mz", str(sum(1 for r in exe if r["category_folder"] == "benign" and r["arch"] in ("NOT_PE", "MZ_NOT_PE"))), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "arch_exe_benign_ia64", str(sum(1 for r in exe if r["category_folder"] == "benign" and r["arch"] == "ia64")), len(exe), "static PE header", "CONFIRMED"),
        row("2.6", "manifest_arch_recorded", "empty on all 9952 manifest rows", n_man, "dike_full_manifest.csv", "CONFIRMED"),
        row("2.7", "sha256_unicos_catalogo", str(len({r["sha256"] for r in ds})), n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.8", "duplicatas_sha256", str(n_ds - len({r["sha256"] for r in ds})), n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.9", "classificacao_pasta_vs_label", str(sum(1 for r in ds if r["label_file"] not in ("NA", r["category_folder"]))), n_ds, "labels/*.csv vs folder", "CONFIRMED"),
        row("2.10", "metadados_familia", "scores present: generic,trojan,ransomware,worm,backdoor,spyware,rootkit,encrypter,downloader; not a single family name", n_ds, "labels/malware.csv", "CONFIRMED"),
        row("2.11", "formatos", f".exe={sum(1 for r in ds if r['extension']=='.exe')}; .ole={sum(1 for r in ds if r['extension']=='.ole')}; dll_bit={sum(1 for r in ds if r['is_dll']=='True')}", n_ds, "dataset_files.csv", "CONFIRMED"),
        row("2.12", "ausentes", str(missing_n), n_man, "missing_samples_277.csv", "CONFIRMED"),
        row("2.13", "explicacao_historica", "12 non-MZ benign holes; 3 PE holes without recovered failure log; 262 malware after index 9690", missing_n, "dike_full_closure_summary.txt; runner skip rule", "PARTIALLY_CONFIRMED"),
        row("2.14", "catalogadas", str(n_ds), n_ds, "dataset files", "CONFIRMED"),
        row("2.14", "selecionadas", str(n_man), n_man, "manifest", "CONFIRMED"),
        row("2.14", "com_relatorio", str(n_zip), n_zip, "dike_full zips", "CONFIRMED"),
        row("2.14", "sem_relatorio", str(missing_n), n_man, "manifest minus zips", "CONFIRMED"),
        row("2.14", "fase2_pulada_SAMPLE_NOT_EXECUTABLE", str(sum(1 for r in zips if r["r1_exit"] == "SAMPLE_NOT_EXECUTABLE")), n_zip, "hybrid reports", "CONFIRMED"),
        row("2.14", "observacao_parcial", str(sum(1 for r in zips if r["comparison_validity"] == "VALID_PARTIAL_OBSERVATION")), n_zip, "hybrid reports", "CONFIRMED"),
        row("2.14", "execucao_completa_dual_NORMAL_EXIT", str(sum(1 for r in zips if r["r1_exit"] == "NORMAL_EXIT" and r["r2_exit"] == "NORMAL_EXIT")), n_zip, "hybrid reports", "CONFIRMED"),
        row("2.14", "submetidas", "reports prove submission for 9675; 12 non-MZ and 262 tail were not submitted by runner rules; 3 PE holes remain NA", n_man, "runner rules and closure", "PARTIALLY_CONFIRMED"),
        row("2.14", "efetivamente_iniciadas", "round1_started is false for 1590 IDLE_STOP rows; that flag is not proof the process did not start", n_zip, "run_lifecycle.round1_started", "INCONSISTENT"),
    ]
    write_fields_findings(OUT / "dataset_characterization.csv", char_rows)

    # architecture distribution table
    arch_rows = []
    for (cat, arch), n in sorted(Counter((r["category_folder"], r["arch"]) for r in exe).items()):
        arch_rows.append({"category": cat, "arch_static": arch, "n_exe": n, "source": "static PE header computed in audit"})
    write_csv(OUT / "dataset_architecture.csv", arch_rows, ["category", "arch_static", "n_exe", "source"])

    # ----- environment -----
    env_rows = [
        env("HOST", "sistema_operacional", "NA", "NOT_AVAILABLE", "no Dike campaign record of the host OS"),
        env("HOST", "versao_build", "NA", "NOT_AVAILABLE", "not recorded"),
        env("HOST", "processador", "NA", "NOT_AVAILABLE", "not recorded"),
        env("HOST", "nucleos", "NA", "NOT_AVAILABLE", "not recorded"),
        env("HOST", "memoria_ram", "NA", "NOT_AVAILABLE", "not recorded"),
        env("HOST", "armazenamento", "NA", "NOT_AVAILABLE", "not recorded"),
        env("HOST", "virtualizacao", "VMware Workstation; vmrun path recorded in campaign script", "PARTIALLY_CONFIRMED", "TOMWare-SPEC2006/scripts/run_dike_pilot_isolated.ps1"),
        env("HOST", "versao_virtualizacao", "NA", "NOT_AVAILABLE", "version not recorded"),
        env("VM", "sistema_operacional", "Windows; guestOS windows9-64", "CONFIRMED", "TOMWare-Win10-x64.vmx"),
        env("VM", "versao_build", "Microsoft Windows NT 10.0.19045.0", "CONFIRMED", "terminal_output.txt of benign/002ce0d28ec990aa"),
        env("VM", "arquitetura", "x64", "CONFIRMED", "VMX guestOS and VM name"),
        env("VM", "memoria_ram", "8192 MB", "CONFIRMED", "VMX memsize"),
        env("VM", "vcpu", "4", "CONFIRMED", "VMX numvcpus"),
        env("VM", "snapshot", "tomware_v3_ready", "CONFIRMED", "campaign script and run_one.ps1"),
        env("VM", "restauracao", "stop hard; revertToSnapshot; start; before each sample", "CONFIRMED", "run_dike_pilot_isolated.ps1"),
        env("VM", "isolamento", "ethernet0.present=FALSE; no sharedFolder enabled in the VMX read during audit", "CONFIRMED", "current VMX and script isolation gate"),
        env("SOFTWARE", "pin", "Pin 3.28; pin.exe SHA-256 " + PIN, "CONFIRMED", "all 9675 reports and current pin.exe hash; pin/README"),
        env("SOFTWARE", "pin_build_completa", "local package name pinadx-vsextension-3.28.98749-g6643ecee5", "PARTIALLY_CONFIRMED", "filename in pin directory; reports store hash not build number"),
        env("SOFTWARE", "tomware_x64", TOOL_X64, "CONFIRMED", "freeze JSON and current DLL hash"),
        env("SOFTWARE", "tomware_x86", TOOL_X86, "CONFIRMED", "freeze JSON and current DLL hash"),
        env("SOFTWARE", "compilador", "project PlatformToolset v142", "PARTIALLY_CONFIRMED", "TOMWare.vcxproj; exact compiler version used on 2026-12-10 not in a build log"),
        env("SOFTWARE", "visual_studio", "NA", "NOT_AVAILABLE", "only toolset recorded"),
        env("SOFTWARE", "python_campanha", "NA", "NOT_AVAILABLE", "guest transcript does not record Python version"),
        env("SOFTWARE", "dependencias", "NA", "NOT_AVAILABLE", "not recorded in campaign reports"),
        env("SOFTWARE", "commit", "0b7baa47848141da5e054f92ae6e56dcb2d6128e", "PARTIALLY_CONFIRMED", "protocol freeze JSON; absent from Dike reports"),
        env("SOFTWARE", "protocolo", "3.2.0-scientific", "CONFIRMED", "9675 reports"),
        env("SOFTWARE", "remoto_local", "https://github.com/TOMWare-analises/TOMWare.git", "CONFIRMED", "git remote -v"),
        env("SOFTWARE", "url_citada_no_pedido", "https://github.com/TOMWare-analises/tomware-hibrid-Pin", "REQUIRES_AUTHOR_CLARIFICATION", "not the local remote"),
    ]
    write_csv(OUT / "experimental_environment.csv", env_rows, ["component", "item", "value", "classification", "evidence"])

    # ----- pintool findings -----
    pin_rows = [
        find("4.1", "sha256_binario_A", TOOL_X86, "7796 reports; local TOMWare32.dll", "CONFIRMED"),
        find("4.1", "sha256_binario_B", TOOL_X64, "1879 reports; local TOMWare.dll", "CONFIRMED"),
        find("4.2", "commit", "0b7baa47848141da5e054f92ae6e56dcb2d6128e recorded in freeze; not stored in Dike reports", "protocol_freeze_3.2.0-scientific.json", "PARTIALLY_CONFIRMED"),
        find("4.3", "compilacao", "DLL file timestamps 2026-12-10; campaign build log NA", "local DLL LastWriteTime", "PARTIALLY_CONFIRMED"),
        find("4.4", "troca_de_versao_durante_campanha", "no; both hashes appear from 2026-12-17 through 2026-12-26", "zip_extract experiment_start_utc", "CONFIRMED"),
        find("4.5", "mesma_especificacao_funcional", "freeze treats them as x86 and x64 builds of the same scientific campaign; bit-level functional equivalence not verified", "freeze JSON", "PARTIALLY_CONFIRMED"),
        find("4.6", "alteracao_compilador_dependencia_protocolo", "no documented change during the Dike campaign; protocol 3.2.0-scientific on all reports", "9675 reports", "CONFIRMED"),
        find("4.7", "periodo_hash_x86", "2026-12-17T02:11:14.588Z to 2026-12-26T15:48:48.639Z", "7796", "CONFIRMED"),
        find("4.7", "periodo_hash_x64", "2026-12-17T02:08:26.866Z to 2026-12-26T15:24:48.104Z", "1879", "CONFIRMED"),
        find("4.8", "hash_x86_todos_arch_x86", "7796", "pintool_version_audit.csv", "CONFIRMED"),
        find("4.8", "hash_x64_arch_x64", "522", "pintool_version_audit.csv", "CONFIRMED"),
        find("4.8", "hash_x64_em_relatorio_x86", "1348; all SAMPLE_NOT_EXECUTABLE; Phase 2 skipped so x86 DLL was not selected", "orchestrator DLL selection rule", "CONFIRMED"),
        find("4.9", "agregar", "only with architecture stratification and the note that 1348 x86 rows did not execute the x86 Pintool", "distribution above", "CONFIRMED"),
        find("4.10", "limitacao", "pintool hash alone does not identify executed architecture when Phase 2 was skipped", "orchestrator", "CONFIRMED"),
    ]
    write_csv(OUT / "pintool_version_findings.csv", pin_rows, ["item_id", "item", "finding", "evidence", "classification"])

    # ----- protocol -----
    proto = [
        proto_row("5.1", "unidade_experimental", "one manifest sample; one R1/R2 pair", "one zip per label; 0 duplicate labels", "CONFIRMED"),
        proto_row("5.2", "rodadas_previstas", "2; R1 Pin knobs off; R2 selected flags plus -mc -mcf", "hybrid report blocks", "CONFIRMED"),
        proto_row("5.3", "rodadas_realizadas", "9675 reports contain both blocks; 1359 skipped Phase 2 as SAMPLE_NOT_EXECUTABLE", "zip_extract.csv", "CONFIRMED"),
        proto_row("5.4", "repeticoes", "1 pair per sample; no independent repetition", "one zip per label", "CONFIRMED"),
        proto_row("5.5", "ordem", "always R1 then R2", "report structure and orchestrator", "CONFIRMED"),
        proto_row("5.6", "randomizacao", "none recorded; manifest order fixed", "manifest and runner", "CONFIRMED"),
        proto_row("5.7", "restauracao_entre_amostras", "stop, revert tomware_v3_ready, start", "run_dike_pilot_isolated.ps1", "CONFIRMED"),
        proto_row("5.8", "restauracao_entre_R1_R2", "none", "run_one.ps1 calls orchestrator once; revert is outside, per sample", "CONFIRMED"),
        proto_row("5.9", "persistencia_entre_rodadas", "possible; same VM session; effect not measured", "same script", "CONFIRMED"),
        proto_row("5.10", "interrupcao", "lock dike_pilot.lock; later closure summary", "dike_full_closure_summary.txt", "PARTIALLY_CONFIRMED"),
        proto_row("5.11", "resultado_incompleto", "zip still collected when guest produced a package; partial states stored in the report", "6696 VALID_PARTIAL_OBSERVATION", "CONFIRMED"),
        proto_row("5.12", "retomada", "runner skips label if zip exists unless -ForceRerun", "campaign script", "CONFIRMED"),
        proto_row("5.13", "registro_final", "preserved zip; zero duplicate labels in dike_full; discarded attempts, if any, are not in that directory", "dike_full", "CONFIRMED"),
        proto_row("5.14", "controle_qualidade", "2026-12-26 audit plus this re-read of 9675 zips", "results/audits/dike_full_*", "CONFIRMED"),
        proto_row("5.15", "protocolo_congelado", "protocol_freeze_3.2.0-scientific.json dated 2026-12-11", "freeze file", "CONFIRMED"),
        proto_row("5.15", "idle_stop", "reports record 45 s; freeze records 30 s; campaign script passes 45", "reports, freeze, runner", "INCONSISTENT"),
        proto_row("5.15", "timeout", "600 s on all 9675 reports", "zip_extract.csv", "CONFIRMED"),
        proto_row("5.1", "experiment_id", "all reports use TOMWare-Corpus-3161, the orchestrator default", "run_provenance", "INCONSISTENT"),
    ]
    write_csv(OUT / "experimental_protocol_audit.csv", proto, ["item_id", "item", "finding", "evidence", "classification"])

    # ----- exit distributions -----
    dist = []
    for scope, subset in [
        ("all", zips),
        ("benign", [r for r in zips if r["category"] == "benign"]),
        ("malware", [r for r in zips if r["category"] == "malware"]),
        ("pintool_x86", [r for r in zips if r["pintool_sha256"] == TOOL_X86]),
        ("pintool_x64", [r for r in zips if r["pintool_sha256"] == TOOL_X64]),
    ]:
        for rnd in ("r1", "r2"):
            for state, n in sorted(Counter(r[f"{rnd}_exit"] for r in subset).items()):
                dist.append({"scope": scope, "round": rnd.upper(), "exit_reason": state, "n": n, "scope_n": len(subset)})
    write_csv(OUT / "execution_state_distribution.csv", dist, ["scope", "round", "exit_reason", "n", "scope_n"])

    # ----- validity summary -----
    val_rows = []
    defs = {
        "VALID": "both rounds VALID, which in this campaign matches NORMAL_EXIT/NORMAL_EXIT",
        "VALID_PARTIAL_OBSERVATION": "at least one round usable but incomplete; pair is not VALID",
        "INVALID_SAMPLE_NOT_EXECUTABLE": "Phase 1 marked the sample not executable; Phase 2 skipped",
        "INVALID_NOT_LAUNCHED": "a round failed to launch and determines comparison validity",
        "INVALID_TELEMETRY_MISSING": "required Round 2 telemetry absent",
    }
    counts = Counter(r["comparison_validity"] for r in zips)
    for name, definition in defs.items():
        val_rows.append(
            {
                "classification": name,
                "definition": definition,
                "n": counts.get(name, 0),
                "denominator": n_zip,
                "timing_eligible": "yes" if name == "VALID" else "no",
                "source": "framework/tomware_scientific_model.py and hybrid reports",
            }
        )
    write_csv(
        OUT / "experimental_validity_summary.csv",
        val_rows,
        ["classification", "definition", "n", "denominator", "timing_eligible", "source"],
    )

    # ----- telemetry findings -----
    tel = [
        find("8.1", "phase2_events", "internal Pintool observation L1 and intervention L2", "zip members", "CONFIRMED"),
        find("8.2", "sysmon", "not present in any of 9675 zip member names", "zip_extract has_sysmon_name", "CONFIRMED"),
        find("8.3", "fontes_habilitadas", "internal telemetry, ui_events.csv, terminal_output.txt enabled; Sysmon not collected", "zip contents", "CONFIRMED"),
        find("8.4", "telemetria_independente_outro_diretorio", "no separate Sysmon package found for this campaign", "local search of campaign outputs", "CONFIRMED"),
        find("8.5", "sysmon_historico", "behavioral files state Sysmon not collected", "8123 behavioral files", "CONFIRMED"),
        find("8.6", "diferenca", "internal telemetry is tool observation; independent behavioral evidence requires Sysmon, which is absent", "behavioral evaluator note", "CONFIRMED"),
        find("8.7", "L1_L2_L3", "L1 observation; L2 recorded intervention; L3 independently verified effect, default NOT_VERIFIED", "protocol freeze and scientific model", "CONFIRMED"),
        find("8.8", "evidencia_comportamental_disponivel", "would require Sysmon behavior_collection; all available behavioral files record NOT_AVAILABLE", "behavioral_eval", "CONFIRMED"),
        find("8.9", "EXCLUDED_NO_TELEMETRY", "7294; classifier excludes when round state is NOT_AVAILABLE because Sysmon is absent; not evidence that behavior was absent", "tomware_behavioral_spec.py", "CONFIRMED"),
        find("8.10", "truncamento", "455 reports; detail event log capped at 32", "telemetry_integrity", "CONFIRMED"),
        find("8.11", "agregados", "when truncated and telemetry collected, reports mark aggregate_counters_complete=true; 1549 COLLECTION_FAILED mark aggregates incomplete", "telemetry_integrity", "CONFIRMED"),
        find("8.12", "conclusoes_permitidas", "internal observation recorded; L2 recorded in part of the corpus; telemetry collection failed on 1549 packages", "counts", "CONFIRMED"),
        find("8.13", "conclusoes_nao_sustentadas", "normal exit is not behavioral preservation; missing telemetry is not absence of behavior; L3 efficacy including any rate above 90 percent is unsupported", "l3=0 on 9675", "CONFIRMED"),
        find("8", "telemetry_OK", "4749", "9675", "CONFIRMED"),
        find("8", "telemetry_OK_WITH_CAVEATS", "3377", "9675", "CONFIRMED"),
        find("8", "telemetry_COLLECTION_FAILED", "1549", "9675", "CONFIRMED"),
        find("8", "behavioral_files", "8123", "9675", "CONFIRMED"),
        find("8", "behavioral_absent", "1552", "9675", "CONFIRMED"),
        find("8", "L3_verified", "0", "9675", "CONFIRMED"),
    ]
    write_csv(OUT / "telemetry_findings.csv", tel, ["item_id", "item", "finding", "evidence", "classification"])

    # ----- timing methodology -----
    timing_method = [
        find("9.1", "fonte", "elapsed_ms; launched rounds record timing_source=kernel_GetProcessTimes", "hybrid report", "CONFIRMED"),
        find("9.2", "unidade", "milliseconds", "hybrid report", "CONFIRMED"),
        find("9.3", "resolucao", "recorded to 0.1 ms", "elapsed_ms values", "CONFIRMED"),
        find("9.4", "inicio_termino", "kernel CreationTime to ExitTime when GetProcessTimes succeeds", "tomware_orchestrator.py", "CONFIRMED"),
        find("9.5", "componentes", "process lifetime of the instrumented round as recorded; poll times retained as diagnostics", "elapsed_wall_ms and elapsed_poll_ms", "CONFIRMED"),
        find("9.6", "custo_inicializacao", "included insofar as process creation is inside GetProcessTimes bounds; separate Pin startup cost is not isolated", "orchestrator timing fields", "PARTIALLY_CONFIRMED"),
        find("9.7", "criterio_comparacao", "only NORMAL_EXIT on both rounds", "overhead_is_comparable", "CONFIRMED"),
        find("9.8", "ausentes", "NA; not replaced by zero", "JISA_master_results.csv", "CONFIRMED"),
        find("9.9", "censura", "IDLE_STOP and HARD_TIMEOUT retained as censored observations and excluded from ratio metrics", "timing_audit.csv", "CONFIRMED"),
        find("9.10", "tempos_invalidos", "skipped rounds record timing_source=skipped; ratios computed only for comparable pairs", "zip_extract", "CONFIRMED"),
        find("9.11", "arredondamento", "elapsed_ms rounded to 1 decimal; ratio stored unrounded in descriptive tables", "orchestrator and statistics", "CONFIRMED"),
        find("9.12", "dominios", "elapsed_ms process time; elapsed_wall_ms wall; elapsed_poll_ms poll; temporal_domains also stores lab wall clock", "hybrid report", "CONFIRMED"),
        find("9", "pares_comparaveis", "1430", "timing_audit.csv", "CONFIRMED"),
        find("9", "mediana_razao", "4.014696", "descriptive_statistics.csv", "CONFIRMED"),
    ]
    write_csv(OUT / "timing_methodology.csv", timing_method, ["item_id", "item", "finding", "evidence", "classification"])

    # ----- statistical tests -----
    mc = stats["mcnemar"]
    sm = stats["stuart_maxwell"]
    tests = [
        {
            "test": "McNemar",
            "applied": "yes",
            "assumption": "paired binary outcome NORMAL_EXIT vs other; fixed R1 then R2 order",
            "n": stats["mcnemar_pairs"],
            "statistic": mc["statistic"],
            "df": mc["df"],
            "p_value": mc["p"],
            "discordant_r1_normal_r2_not": mc["b"],
            "discordant_r1_not_r2_normal": mc["c"],
            "interpretation_limit": "measures marginal asymmetry; does not prove causation; order was not randomized",
        },
        {
            "test": "Stuart-Maxwell",
            "applied": "yes",
            "assumption": "paired multinomial margins; SAMPLE_NOT_EXECUTABLE omitted because absent from launched pairs; TELEMETRY_FAILURE cell count is 1",
            "n": stats["mcnemar_pairs"],
            "statistic": sm["statistic"],
            "df": sm["df"],
            "p_value": sm["p"],
            "discordant_r1_normal_r2_not": "NA",
            "discordant_r1_not_r2_normal": "NA",
            "interpretation_limit": "sparse TELEMETRY_FAILURE cell limits chi-square approximation; not causal",
        },
        {
            "test": "Wilcoxon_signed_rank",
            "applied": "no",
            "assumption": "symmetry of paired differences not met; delta skewness " + str(stats["delta_skewness"]),
            "n": stats["comparable_n"],
            "statistic": "NA",
            "df": "NA",
            "p_value": "NA",
            "discordant_r1_normal_r2_not": "NA",
            "discordant_r1_not_r2_normal": "NA",
            "interpretation_limit": "paired comparison reported as median difference and bootstrap interval",
        },
        {
            "test": "paired_bootstrap",
            "applied": "yes",
            "assumption": "resample pairs; 4000 reps; seed 20270101",
            "n": stats["comparable_n"],
            "statistic": stats["ratio_median"],
            "df": "NA",
            "p_value": "NA",
            "discordant_r1_normal_r2_not": "NA",
            "discordant_r1_not_r2_normal": "NA",
            "interpretation_limit": "95 percent percentile interval for the median ratio",
        },
        {
            "test": "effect_size",
            "applied": "yes",
            "assumption": "median ratio and median difference on comparable pairs; outliers retained",
            "n": stats["comparable_n"],
            "statistic": stats["ratio_median"],
            "df": "NA",
            "p_value": "NA",
            "discordant_r1_normal_r2_not": "NA",
            "discordant_r1_not_r2_normal": "NA",
            "interpretation_limit": "applies only to 1430 dual NORMAL_EXIT pairs",
        },
    ]
    write_csv(
        OUT / "statistical_tests.csv",
        tests,
        [
            "test",
            "applied",
            "assumption",
            "n",
            "statistic",
            "df",
            "p_value",
            "discordant_r1_normal_r2_not",
            "discordant_r1_not_r2_normal",
            "interpretation_limit",
        ],
    )

    # ----- overlap -----
    overlap = [
        {"artifact": "docs/manuscripts/TOMWare_M_JISA_full_draft.md", "dataset": "corpus_isolated freeze", "n": "3133", "shared_with_dike_labels": "0", "experiment_id_note": "distinct corpus", "tool_version": "protocol 3.2.0-scientific freeze", "reused_metrics": "not reusable as Dike results", "classification": "CONFIRMED"},
        {"artifact": "docs/manuscripts/JISA_sections_1_3_prose.md", "dataset": "corpus_isolated freeze", "n": "3133", "shared_with_dike_labels": "0", "experiment_id_note": "distinct corpus", "tool_version": "freeze", "reused_metrics": "not reusable as Dike results", "classification": "CONFIRMED"},
        {"artifact": "docs/manuscripts/article_tables_csv", "dataset": "corpus_isolated freeze", "n": "3133", "shared_with_dike_labels": "0", "experiment_id_note": "distinct corpus", "tool_version": "freeze", "reused_metrics": "818 comparable pairs belong to freeze", "classification": "CONFIRMED"},
        {"artifact": "docs/manuscripts/TOMWare_JISA_dike9675.tex", "dataset": "DikeDataset collected packages", "n": "9675", "shared_with_dike_labels": "9675", "experiment_id_note": "local draft; no submission record", "tool_version": "same Pin campaign", "reused_metrics": "draft of this campaign", "classification": "CONFIRMED"},
        {"artifact": "experiment/protocol/protocol.md legacy campaign", "dataset": "100 PE", "n": "9000 runs", "shared_with_dike_labels": "NA", "experiment_id_note": "protocol document says do not mix", "tool_version": "legacy DLL", "reused_metrics": "not Dike", "classification": "CONFIRMED"},
        {"artifact": "SPEC CPU2006 stratum", "dataset": "SPEC not Dike", "n": "partial", "shared_with_dike_labels": "0", "experiment_id_note": "DUAL_STRATUM.md", "tool_version": "separate runner", "reused_metrics": "not Dike", "classification": "CONFIRMED"},
        {"artifact": "external editorial history", "dataset": "NA", "n": "NA", "shared_with_dike_labels": "NA", "experiment_id_note": "no local submission receipt", "tool_version": "NA", "reused_metrics": "comparison pending", "classification": "NOT_AVAILABLE"},
    ]
    write_csv(
        OUT / "scientific_overlap_audit.csv",
        overlap,
        ["artifact", "dataset", "n", "shared_with_dike_labels", "experiment_id_note", "tool_version", "reused_metrics", "classification"],
    )

    # ----- integrity -----
    integrity = [
        integ("zips_read", "9675", "CONFIRMED"),
        integ("crc_ok", str(sum(1 for r in zips if r.get("zip_ok") == "True")), "CONFIRMED"),
        integ("hybrid_present", str(sum(1 for r in zips if r.get("has_hybrid") == "True")), "CONFIRMED"),
        integ("duplicate_labels", "0", "CONFIRMED"),
        integ("zips_not_in_manifest", "0", "CONFIRMED"),
        integ("manifest_without_zip", "277", "CONFIRMED"),
        integ("unusual_ecc", "3372c1edab46837f; member phase1_static.json.ecc; not JSON; hybrid remains readable", "CONFIRMED"),
        integ("unusual_ezz", "7bdc23cc435305da; member phase1_static.json.ezz; package also contains HELP_TO_SAVE_FILES.txt; ransom note not reproduced", "CONFIRMED"),
        integ("manifest_sha256_column", "empty on all 9952 rows; audit recomputed SHA-256 from catalog files", "CONFIRMED"),
        integ("local_paths", "reports and manifest contain laboratory local paths", "CONFIRMED"),
        integ("credentials_in_audit_package", "guest password not copied into audit CSVs", "CONFIRMED"),
        integ("sample_executable_inside_result_zip", "result zips contain JSON, transcript and CSV; not the sample executable", "CONFIRMED"),
        integ("published_remote", "local remote TOMWare.git; requested URL tomware-hibrid-Pin is not that remote", "REQUIRES_AUTHOR_CLARIFICATION"),
        integ("dike_results_in_git", "no", "CONFIRMED"),
    ]
    write_csv(OUT / "artifact_integrity.csv", integrity, ["item", "finding", "classification"])

    # ----- final report as CSV -----
    report = []
    report += section_rows("1_executive_summary", [
        ("relatorios", "9675", n_zip, "zip_extract.csv", "CONFIRMED", "collected packages only"),
        ("benignos_coletados", "968", n_zip, "zip_extract.csv", "CONFIRMED", ""),
        ("malware_coletado", "8707", n_zip, "zip_extract.csv", "CONFIRMED", ""),
        ("ausentes", "277", n_man, "manifest minus zips", "CONFIRMED", ""),
        ("valid", "1430", n_zip, "comparison_validity", "CONFIRMED", "timing metrics only on these pairs"),
        ("partial", "6696", n_zip, "comparison_validity", "CONFIRMED", ""),
        ("not_executable", "1359", n_zip, "comparison_validity", "CONFIRMED", ""),
        ("not_launched", "189", n_zip, "comparison_validity", "CONFIRMED", ""),
        ("telemetry_missing", "1", n_zip, "comparison_validity", "CONFIRMED", ""),
        ("timeout_s", "600", n_zip, "all reports", "CONFIRMED", ""),
        ("idle_s", "45", n_zip, "all reports; freeze says 30", "INCONSISTENT", ""),
        ("median_ratio", "4.014696", 1430, "comparable pairs", "CONFIRMED", "preliminary 4.01 is the same value rounded to two decimals"),
        ("l3_verified", "0", n_zip, "effects_verified_l3", "CONFIRMED", "efficacy above 90 percent not supported"),
    ])
    report += section_rows("2_dataset", [(r["item"], r["finding"], r["n_records"], r["evidence"], r["classification"], "") for r in char_rows])
    report += section_rows("3_environment", [(r["item"], r["value"], "NA", r["evidence"], r["classification"], r["component"]) for r in env_rows])
    report += section_rows("4_pintool", [(r["item"], r["finding"], r["evidence"], r["evidence"], r["classification"], "") for r in pin_rows])
    report += section_rows("5_protocol", [(r["item"], r["finding"], "NA", r["evidence"], r["classification"], "") for r in proto])
    report += section_rows("6_execution_states", [
        ("NORMAL_EXIT_requires_zero", "no; codes 1 to 255 without crash NTSTATUS are NORMAL_EXIT", n_zip, "tomware_scientific_model.py", "CONFIRMED", ""),
        ("r1_normal_nonzero", str(sum(1 for r in zips if r["r1_exit"] == "NORMAL_EXIT" and r["r1_returncode"] not in ("0",))), n_zip, "zip_extract", "CONFIRMED", ""),
        ("r2_normal_nonzero", str(sum(1 for r in zips if r["r2_exit"] == "NORMAL_EXIT" and r["r2_returncode"] not in ("0",))), n_zip, "zip_extract", "CONFIRMED", ""),
        ("states_mutually_exclusive", "one exit_reason per round", n_zip, "classifier", "CONFIRMED", ""),
        ("priority", "SAMPLE_NOT_EXECUTABLE, then NOT_LAUNCHED, then instrumentation crash, idle, timeout, crash codes, normal, then telemetry failure", n_zip, "classify_exit_reason", "CONFIRMED", ""),
    ])
    report += section_rows("7_validity", [(r["classification"], str(r["n"]), n_zip, r["source"], "CONFIRMED", r["definition"]) for r in val_rows])
    report += section_rows("8_telemetry", [(r["item"], r["finding"], r["evidence"], r["evidence"], r["classification"], "") for r in tel])
    report += section_rows("9_timing", [(r["item"], r["finding"], r["evidence"], r["evidence"], r["classification"], "") for r in timing_method])
    report += section_rows("10_statistics", [
        ("comparable_n", "1430", 1430, "descriptive_statistics.csv", "CONFIRMED", "139 benign, 1291 malware"),
        ("median_ratio", "4.014696", 1430, "bootstrap CI 3.911744 to 4.095294", "CONFIRMED", "not corpus-wide overhead"),
        ("wilcoxon", "not applied", 1430, "delta skewness -7.5243", "CONFIRMED", "symmetry assumption failed"),
        ("outliers_removed", "0", 1430, "two ratios below 1 retained", "CONFIRMED", ""),
    ])
    report += section_rows("11_overlap", [(r["artifact"], r["dataset"] + "; n=" + str(r["n"]), r["shared_with_dike_labels"], r["reused_metrics"], r["classification"], "") for r in overlap])
    report += section_rows("12_integrity", [(r["item"], r["finding"], "9675", "static zip inspection", r["classification"], "") for r in integrity])
    report += section_rows("13_master", [
        ("JISA_master_results_rows", "9952", 9952, "JISA_master_results.csv", "CONFIRMED", "missing values are NA"),
    ])
    report += section_rows("14_unresolved", [
        ("hole_04720bfdcf208646", "cause NA", 1, "no failure log recovered", "NOT_AVAILABLE", ""),
        ("hole_077a5c96cfd86444", "cause NA", 1, "no failure log recovered", "NOT_AVAILABLE", ""),
        ("hole_29ac2e0d0a5ced71", "cause NA", 1, "no failure log recovered", "NOT_AVAILABLE", ""),
        ("stop_reason_beyond_closure", "closure records stop at 9690/9952; further cause NA", 262, "dike_full_closure_summary.txt", "PARTIALLY_CONFIRMED", ""),
        ("dataset_clone_version", "NA", n_ds, "not recorded", "NOT_AVAILABLE", ""),
        ("host_environment", "NA", "NA", "not recorded", "NOT_AVAILABLE", ""),
        ("compiler_visual_studio_python", "NA", "NA", "not recorded", "NOT_AVAILABLE", ""),
        ("repository_url", "requested URL differs from local remote", "NA", "git remote", "REQUIRES_AUTHOR_CLARIFICATION", ""),
        ("prior_submission", "no local receipt", "NA", "manuscripts folder", "NOT_AVAILABLE", ""),
    ])
    report += section_rows("15_publication", [
        ("may_publish_with_limits", "dataset characterization; coverage 9675/9952; exit and validity distributions; overhead on 1430 pairs; L3 unverified; Pin and DLL hashes", n_zip, "this audit", "CONFIRMED", ""),
        ("must_not_publish_as_result", "efficacy above 90 percent; behavioral equivalence; corpus-wide overhead; mixture with freeze N=3133; filled values for 277 missing samples", n_man, "this audit", "CONFIRMED", ""),
    ])
    write_csv(
        OUT / "JISA_scientific_audit_report.csv",
        report,
        ["section", "item", "finding", "n_records", "evidence", "classification", "limitations"],
    )

    # one consolidated file the user asked to assemble as CSV
    consolidated = []
    for r in report:
        consolidated.append(r)
    write_csv(
        OUT / "JISA_scientific_audit.csv",
        consolidated,
        ["section", "item", "finding", "n_records", "evidence", "classification", "limitations"],
    )

    # dictionary extension note
    print(
        json.dumps(
            {
                "missing_rows": len(missing_rows),
                "report_rows": len(report),
                "audit_csv": str(OUT / "JISA_scientific_audit.csv"),
                "master_rows_expected": 9952,
            },
            indent=2,
        )
    )


def row(item_id, item, finding, n, evidence, classification):
    return {
        "item_id": item_id,
        "item": item,
        "finding": finding,
        "n_records": n,
        "evidence": evidence,
        "classification": classification,
    }


def write_fields_findings(path, rows):
    write_csv(path, rows, ["item_id", "item", "finding", "n_records", "evidence", "classification"])


def env(component, item, value, classification, evidence):
    return {"component": component, "item": item, "value": value, "classification": classification, "evidence": evidence}


def find(item_id, item, finding, evidence, classification):
    return {"item_id": item_id, "item": item, "finding": finding, "evidence": evidence, "classification": classification}


def proto_row(item_id, item, finding, evidence, classification):
    return {"item_id": item_id, "item": item, "finding": finding, "evidence": evidence, "classification": classification}


def integ(item, finding, classification):
    return {"item": item, "finding": finding, "classification": classification}


def section_rows(section, items):
    out = []
    for item, finding, n, evidence, classification, limitations in items:
        out.append(
            {
                "section": section,
                "item": item,
                "finding": finding,
                "n_records": n,
                "evidence": evidence,
                "classification": classification,
                "limitations": limitations or "NA",
            }
        )
    return out


if __name__ == "__main__":
    main()
