# Sobreposição científica

## Estudos locais identificados

| Artefato | Dataset | N | Relação com a campanha Dike |
|---|---|---:|---|
| `docs/manuscripts/TOMWare_M_JISA_full_draft.md` e PDF | corpus freeze `corpus_isolated` | 3133 | outro corpus; o draft declara N=3133, 1161 malware e 1972 benignos |
| `docs/manuscripts/JISA_sections_1_3_prose.md` | mesmo freeze | 3133 | mesmo estrato anterior |
| `docs/manuscripts/article_tables_csv/` | freeze | 3133 | tabelas do freeze |
| `docs/manuscripts/TOMWare_JISA_dike9675.tex` | Dike, pacotes coletados | 9675 | rascunho local desta campanha; não há registro de submissão |
| Campanha legada 9000 runs | 100 PE, outro protocolo | 9000 execuções | `experiment/protocol/protocol.md` manda não misturar |
| SPEC CPU2006 | SPEC, não Dike | parcial | `TOMWare-SPEC2006/experiments/DUAL_STRATUM.md` |

A sobreposição de identificadores entre `corpus_isolated` e `dike_full` foi medida nesta máquina como zero labels em comum. São corpora distintos.

O DikeDataset, segundo o README do próprio dataset, já foi usado por outros estudos de classificação estática. Esses estudos externos não são resultados TOMWare. A lista está no README local do dataset.

## Submissões anteriores

Não há, nos artefatos locais, comprovante de submissão do manuscrito Dike ao JISA. O draft JISA existente no repositório trata do freeze N=3133. Se existir submissão externa não arquivada aqui, a comparação permanece pendente.

Classificação: **PARTIALLY_CONFIRMED** para sobreposição local. **NOT_AVAILABLE** para o histórico editorial externo.

## Resultados exclusivos desta campanha

Os 9675 pacotes em `vm_results/corpus_strata/dike_full` não pertencem ao freeze N=3133. Métricas do freeze, como 818 pares comparáveis e razão geométrica 3,49, não podem ser reutilizadas como resultados Dike.
