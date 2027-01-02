# Auditoria do protocolo experimental

## Unidade e rodadas

| Questão | Resposta | Evidência | Classificação |
|---|---|---|---|
| Unidade experimental | uma amostra do manifesto, um par R1/R2 | um zip por label; 9675 zips, zero labels duplicados | CONFIRMED |
| Rodadas previstas | 2: R1 Pin com knobs off; R2 Pin com flags selecionadas, `-mc -mcf` | campos `phase2_round1_pin_only` e `phase2_round2_tomware` | CONFIRMED |
| Rodadas realizadas | 9675 relatórios contêm os dois blocos. Em 1359 casos a Fase 2 foi pulada como `SAMPLE_NOT_EXECUTABLE` | extract | CONFIRMED |
| Repetições independentes | 1 par por amostra; nenhuma repetição | um zip por label | CONFIRMED |
| Ordem | R1 e depois R2 | estrutura do relatório e orquestrador | CONFIRMED |
| Randomização ou contrabalanceamento | não há semente nem ordem alternada nos artefatos Dike | manifesto em ordem fixa; script percorre o CSV | CONFIRMED |
| Restauração entre amostras | stop, revert `tomware_v3_ready`, start | `run_dike_pilot_isolated.ps1` | CONFIRMED |
| Restauração entre R1 e R2 | não há revert entre as duas rodadas da mesma amostra | `run_one.ps1` chama o orquestrador uma vez; o revert está no loop externo, por amostra | CONFIRMED |
| Persistência entre R1 e R2 | possível: mesma sessão da VM, sem restauração intermediária | mesmo script | CONFIRMED como possibilidade de desenho; efeito não medido |
| Interrupção | lock `dike_pilot.lock`; encerramento registrado depois em `dike_full_closure_summary.txt` | closure 2026-12-26 | PARTIALLY_CONFIRMED |
| Resultado incompleto | zip coletado mesmo assim quando o guest produz o pacote; estados parciais ficam no relatório | 6696 `VALID_PARTIAL_OBSERVATION` | CONFIRMED |
| Retomada | o runner pula label se o zip já existe, salvo `-ForceRerun` | script | CONFIRMED |
| Escolha do registro final | o primeiro zip preservado; não há regra de múltiplas tentativas nos zips finais | zero labels duplicados em `dike_full` | CONFIRMED para o arquivo final; tentativas descartadas, se houve, não estão nesse diretório |
| Controle de qualidade | auditoria posterior de 2026-12-26; esta auditoria releu os 9675 zips | `results/audits/dike_full_*` | CONFIRMED |
| Protocolo congelado | `protocol_freeze_3.2.0-scientific.json`, status `FROZEN_FOR_CORPUS_CAMPAIGN`, 2026-12-11 | arquivo de freeze | CONFIRMED como documento; ver inconsistência de idle |

## Inconsistência de idle stop

O freeze registra `idle_stop_s = 30`. Os 9675 relatórios Dike registram `idle_stop_s = 45`. O runner `run_dike_pilot_isolated.ps1` passa `-IdleTimeoutSec 45`. O default de `run_one.ps1` é 30, mas a campanha passa o valor do runner.

Classificação: **INCONSISTENT**. O valor efetivamente gravado na campanha Dike é 45 s. O documento de freeze não descreve essa campanha.

`experiment/protocol/protocol.md` descreve outra campanha, de 100 PE e 9000 execuções, e não é o protocolo Dike.

Timeout máximo: 600 s em todos os relatórios. **CONFIRMED**.

Identificador de experimento: todos os relatórios trazem `TOMWare-Corpus-3161`, que é o default do orquestrador quando `TOMWARE_EXPERIMENT_ID` não está definido. Esse identificador não distingue a campanha Dike do freeze N=3133. **INCONSISTENT** como identificador exclusivo da campanha Dike.
