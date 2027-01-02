# TOMWare JISA Scientific Audit

Entrega em CSV. Sem amostras, executaveis, zips originais ou credenciais.

## Arquivo consolidado

- `JISA_scientific_audit.csv` — uma linha por item da auditoria, com evidencia, quantidade de registros e classificacao.
- `JISA_scientific_audit_report.csv` — o mesmo conteudo do relatorio final, em CSV.
- `JISA_master_results.csv` — 9952 linhas, uma por amostra do manifesto. Valores ausentes = `NA`.

## Reproducao

```powershell
python C:\Users\laert\TOMWare\scripts\jisa_extract_dike_audit.py
python C:\Users\laert\TOMWare\scripts\jisa_build_scientific_audit.py
python C:\Users\laert\TOMWare\scripts\jisa_export_audit_csv.py
```

Os scripts leem os artefatos originais e nao os alteram.
