# Auditoria científica JISA — campanha Pin DikeDataset

Data da auditoria: 2027-01-01.
Escopo: artefatos existentes. Nenhuma amostra foi executada. Os zips originais não foram modificados.

## 1. Executive Summary

A campanha Pin do DikeDataset não coletou 9952 resultados. O manifesto selecionou 9952 executáveis. O diretório de resultados contém 9675 pacotes íntegros. Faltam 277 relatórios.

Os números preliminares abaixo foram recalculados a partir dos zips:

| Quantidade preliminar | Valor recalculado | Classificação |
|---|---:|---|
| Relatórios | 9675 | CONFIRMED |
| Benignos coletados | 968 | CONFIRMED |
| Malware coletado | 8707 | CONFIRMED |
| Ausentes | 277 | CONFIRMED |
| Comparações temporalmente válidas | 1430 | CONFIRMED |
| Observações parciais | 6696 | CONFIRMED |
| Não executáveis | 1359 | CONFIRMED |
| Falhas de inicialização na comparação | 189 | CONFIRMED |
| Telemetria exigida ausente | 1 | CONFIRMED |
| Timeout | 600 s em todos os relatórios | CONFIRMED |
| Idle | 45 s em todos os relatórios; o freeze diz 30 s | INCONSISTENT |
| Mediana da razão | 4.0147 | CONFIRMED para os 1430 pares |

A evidência sustenta um relato de observação, estados de execução e overhead apenas nos pares com encerramento normal nas duas rodadas. Não sustenta eficácia L3, equivalência comportamental, nem qualquer taxa de eficácia acima de 90%.

## 2. Dataset Characterization

Origem oficial documentada no README local: DikeDataset, arquivos PE e OLE, labels de malice e famílias. Os PE vêm do dataset Figshare citado no README; OLE maliciosos vêm do MalwareBazaar; OLE benignos foram reunidos por busca. Licença local: MIT, copyright 2021 Iosif George-Andrei.

Obtenção local registrada: `sample_downloads/README_QUARANTINE.txt`, 2026-12-11, descreve o repositório clonado. O `README.md` do dataset tem data de criação 2026-12-11. Versão ou commit do clone: **NOT_AVAILABLE**.

| Conjunto | N | Classificação |
|---|---:|---|
| Arquivos catalogados | 11923 | CONFIRMED |
| Benignos catalogados | 1082 | CONFIRMED |
| Malware catalogado | 10841 | CONFIRMED |
| `.exe` | 9952 | CONFIRMED |
| `.ole` excluídos | 1971 | CONFIRMED |
| Selecionados no manifesto | 9952 | CONFIRMED |
| SHA-256 únicos no catálogo | 11923 | CONFIRMED |
| Duplicatas de SHA-256 | 0 | CONFIRMED |

Inclusão: todos os `.exe` das pastas benign e malware, marcados `EXECUTABLE` com motivo `dike_full_stratum_all_exe`. Exclusão: 1971 arquivos `.ole`.

Arquitetura estática dos `.exe`: malware x86 8967, malware x64 3, benigno x64 520, benigno x86 441, benigno sem PE válido 20, benigno IA-64 1. O manifesto não gravou arquitetura.

Inconsistência de classificação de pasta versus arquivo de labels: 0. Metadados de família: presentes como escores no CSV de labels, não como nome único de família. 925 arquivos PE têm o bit de DLL.

Das 277 ausências: 12 benignos não são MZ e o runner pula arquivo que não começa com MZ; 2 benignos PE e 1 malware PE são buracos sem log de falha recuperado; 262 malware estão depois do índice 9690, e o registro de encerramento diz que a campanha parou em 9690/9952.

## 3. Experimental Environment

Ver `experimental_environment.md`. Host da campanha: **NOT_AVAILABLE**. Guest: Windows NT 10.0.19045.0, 4 vCPU, 8192 MB, snapshot `tomware_v3_ready`, rede desabilitada no VMX. Pin hash confirmado. Versão completa do compilador e do Python guest: **NOT_AVAILABLE**.

## 4. Software and Binary Provenance

Ver `pintool_version_report.md`. Os dois hashes são as DLLs x86 e x64 do freeze, não duas versões sucessivas. 1348 relatórios x86 `SAMPLE_NOT_EXECUTABLE` carregam o hash x64 porque a seleção da DLL de 32 bits é pulada quando a Fase 2 não roda.

## 5. Experimental Protocol

Ver `experimental_protocol_audit.md`. Uma repetição, ordem fixa R1 depois R2, restauração por amostra e não entre rodadas. Idle gravado 45 s contra 30 s no freeze: **INCONSISTENT**.

## 6. Execution Outcome Definitions

Ver `execution_state_dictionary.csv` e `execution_state_audit.csv`.

R1: {'APPLICATION_CRASH': 4903, 'IDLE_STOP': 1591, 'SAMPLE_NOT_EXECUTABLE': 1359, 'NOT_LAUNCHED': 176, 'NORMAL_EXIT': 1646}.
R2: {'APPLICATION_CRASH': 5062, 'HARD_TIMEOUT': 310, 'SAMPLE_NOT_EXECUTABLE': 1359, 'NOT_LAUNCHED': 189, 'NORMAL_EXIT': 2588, 'IDLE_STOP': 166, 'TELEMETRY_FAILURE': 1}.

`NORMAL_EXIT` não exige código zero. R1 normal com código diferente de zero: 429. R2: 382.

O campo de ciclo de vida `round1_started` é falso em 1590 casos `IDLE_STOP`. Esse flag não é prova de que a rodada não começou. A definição no orquestrador depende de return code e stdout.

Inconsistências detectadas pelas regras desta auditoria: 446 linhas com pelo menos um flag. A maior parte é `NORMAL_EXIT` com código diferente de zero, que o classificador permite.

## 7. Experimental Validity

| Classe | N |
|---|---:|
| VALID | 1430 |
| VALID_PARTIAL_OBSERVATION | 6696 |
| INVALID_SAMPLE_NOT_EXECUTABLE | 1359 |
| INVALID_NOT_LAUNCHED | 189 |
| INVALID_TELEMETRY_MISSING | 1 |

`VALID` coincide exatamente com `NORMAL_EXIT` nas duas rodadas: divergências = 0. A regra de comparação reconstruída a partir dos estados coincide com o campo gravado, exceto 0 linhas marcadas para revisão.

A exclusão das observações incompletas da métrica temporal está no próprio protocolo: a razão só é interpretável quando as duas rodadas terminam normalmente. Isso evita tratar timeout ou idle como tempo de execução completo. O custo é viés de seleção: restam amostras que conseguem sair normalmente sob Pin.

## 8. Telemetry Availability

Ver `behavioral_evidence_report.md`. Sysmon não foi coletado. Evidência comportamental independente: indisponível em todos os relatórios.

## 9. Statistical Results

Pares comparáveis: 1430, sendo 139 benignos e 1291 malware.
Mediana da razão: 4.0147 (IC bootstrap 95% 3.9117 a 4.0953).
Tabelas completas: `descriptive_statistics.csv`, `transition_matrix.csv`, `statistical_analysis.md`.

A mediana recalculada é 4.0147. O valor preliminar 4,01 é o mesmo resultado arredondado a duas casas. A tabela guarda o valor sem esse arredondamento.

## 10. Sensitivity Analysis

A razão foi reestratificada por categoria, arquitetura, hash da Pintool, flags e código de saída zero. Os números estão em `descriptive_statistics.csv`. A maior parte dos pares comparáveis é x86 e usa o hash x86. Qualquer mediana agregada é dominada por esse estrato.

Restringir a códigos de saída zero muda o denominador. Essa restrição é uma análise de sensibilidade, não a definição de `NORMAL_EXIT` usada pela campanha.

## 11. Reproducibility Assessment

Reproduzível a partir dos zips: contagens, estados, validade, hashes, tempos e razões.
Não reproduzível só com estes artefatos: ambiente do host, versão do compilador, versão do Python guest, commit gravado dentro de cada relatório, e causa dos três buracos PE.
O manifesto não contém SHA-256. Esta auditoria recalculou os hashes a partir dos arquivos catalogados.

## 12. Threats to Validity

- Cobertura incompleta: 277 amostras sem relatório.
- Uma única repetição e ordem fixa R1-R2.
- Sem restauração entre R1 e R2.
- Idle 45 s diverge do freeze de 30 s.
- `experiment_id` repetido `TOMWare-Corpus-3161`.
- Pares temporais são uma minoria selecionada.
- Duas arquiteturas de Pintool, com hash x64 gravado também em casos x86 não executados.
- Sysmon ausente.
- Contadores inconsistentes em parte dos relatórios; totais de syscall direto não devem ser publicados sem essa ressalva.
- Dois pacotes tiveram arquivos de saída alterados no guest.

## 13. Scientific Limitations

A campanha mede o que o monitor registrou. Não mede preservação comportamental. Não mede eficácia L3. Overhead mediano não se aplica ao corpus inteiro. Resultados do freeze N=3133 não são resultados desta campanha.

## 14. Unresolved Issues

- Causa dos buracos `04720bfdcf208646`, `077a5c96cfd86444` e `29ac2e0d0a5ced71`.
- Motivo da parada em 9690/9952, além do registro de encerramento.
- Versão do dataset clonado.
- Hardware e sistema do host.
- Versões de compilador, Visual Studio e Python usadas na campanha.
- URL pública correta do repositório.
- Se o draft N=3133 já foi submetido.

## 15. Evidence Supporting Publication

Pode ser publicado, com as limitações acima:

- caracterização do DikeDataset e do subconjunto executável;
- cobertura 9675/9952;
- distribuição de estados e de validade;
- overhead somente nos 1430 pares comparáveis;
- ausência de verificação L3;
- proveniência dos hashes de Pin e das duas DLLs.

Não pode ser publicado como resultado:

- eficácia superior a 90%;
- equivalência comportamental;
- overhead do corpus completo;
- mistura com o freeze N=3133;
- qualquer valor preenchido para as 277 amostras sem relatório.
