# Evidência comportamental e telemetria

## Fontes

| Fonte | Finalidade | Disponível na campanha | Habilitada | Classificação |
|---|---|---|---|---|
| Telemetria interna da Pintool (`phase2_events`, contadores) | observação L1 e intervenção L2 | sim, nos pacotes | sim, na R2 | CONFIRMED |
| `ui_events.csv` | janelas novas no guest | sim, nos zips | sim | CONFIRMED |
| `terminal_output.txt` | transcript do guest | sim, 9675 | sim | CONFIRMED |
| Sysmon | evidência comportamental independente | não | não | CONFIRMED |
| Avaliação comportamental | classificador sobre Sysmon | arquivo presente em 8123 pacotes | o classificador rodou, mas a coleta Sysmon está `NOT_AVAILABLE` | CONFIRMED |

Sysmon não aparece em nenhum nome de arquivo dos 9675 zips. Os 8123 arquivos de avaliação comportamental registram `behavior_collection=NOT_AVAILABLE` e a nota de que Sysmon não foi coletado. Não foi encontrado diretório separado de Sysmon para esta campanha.

## Contagens verificadas

- Telemetria `OK`: 4749
- `OK_WITH_CAVEATS`: 3377
- `COLLECTION_FAILED`: 1549
- Truncamento do log detalhado: 455
- Arquivos de avaliação comportamental: 8123
- `EXCLUDED_NO_TELEMETRY`: 7294
- `EXCLUDED_NOT_MALWARE`: 829
- Avaliação comportamental ausente: 1552
- L3 verificado: 0. Todos os 9675 relatórios têm `effects_verified_l3 = 0`.

## L1, L2 e L3

O freeze e o modelo científico separam:

- L1: observação de chamadas ou mecanismos.
- L2: intervenção registrada pela ferramenta.
- L3: efeito verificado por evidência independente. O default é `NOT_VERIFIED`.

Nesta campanha, L3 permanece não verificado. Contagem de mitigação não é eficácia.

## EXCLUDED_NO_TELEMETRY

O especificador comportamental marca `EXCLUDED_NO_TELEMETRY` quando o estado da rodada é `NOT_AVAILABLE`. Isso ocorre porque a coleta Sysmon não existe. A nota do próprio avaliador diz que a amostra ainda pode estar `OBSERVED` pela telemetria interna. Portanto `EXCLUDED_NO_TELEMETRY` significa ausência de telemetria comportamental independente, não ausência de comportamento da amostra.

## Truncamento

O teto documentado no relatório é 32 eventos detalhados. Quando `detail_event_log_truncated=true`, o relatório também registra `aggregate_counters_complete=true` nos casos com telemetria. Os contadores agregados são a fonte completa declarada. O log detalhado não é completo acima do teto. 1549 registros têm truncamento `NOT_AVAILABLE` porque a coleta falhou; nesses casos os contadores agregados estão marcados incompletos.

## Conclusões permitidas

- A campanha registrou observação interna e, em parte dos casos, intervenção L2.
- A telemetria interna falhou em 1549 pacotes.
- Não há confirmação de equivalência comportamental.

## Conclusões não sustentadas

- Encerramento normal não prova preservação de comportamento.
- Ausência de Sysmon não prova ausência de comportamento.
- Nenhuma taxa de eficácia L3, inclusive qualquer valor acima de 90%, é sustentada.
