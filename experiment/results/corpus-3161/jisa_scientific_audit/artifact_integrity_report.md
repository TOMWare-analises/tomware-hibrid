# Integridade dos artefatos

Inspeção estática apenas. Nenhum conteúdo foi executado. Os zips originais não foram alterados.

## Zips

- Zips lidos: 9675
- `ZipFile.testzip` sem falha de CRC: 9675
- Híbrido presente: 9675
- Labels duplicados: 0
- Zips fora do manifesto: 0
- Manifesto sem zip: 277

## Extensões incomuns

Dois pacotes contêm extensão incomum:

| Label | Extensão | Membro | Leitura estática |
|---|---|---|---|
| `3372c1edab46837f` | `.ecc` | `phase1_static.json.ecc` | o membro não começa como JSON; o híbrido e os eventos continuam legíveis |
| `7bdc23cc435305da` | `.ezz` | `phase1_static.json.ezz` | o membro não começa como JSON; o pacote também contém `HELP_TO_SAVE_FILES.txt` |

Esses membros são consistentes com alteração de arquivos dentro do guest durante a execução. O conteúdo cifrado ou a nota de resgate não foram reproduzidos neste pacote de auditoria. A presença desses arquivos mostra que o diretório de saída do guest não ficou imune à amostra. O relatório híbrido dessas duas amostras continua presente.

## Manifesto

O manifesto tem 9952 linhas, todas `EXECUTABLE`, motivo `dike_full_stratum_all_exe`. As colunas `sha256`, `arch`, `subsystem`, `packers`, `dll_count`, `fn_count` e `entropy` estão vazias. A correspondência com os arquivos foi refeita nesta auditoria pelo prefixo de 16 hex do SHA-256 calculado.

## Caminhos, segredos e conteúdo

- Os relatórios e o manifesto contêm caminhos locais do laboratório.
- Os transcripts do guest registram o nome do computador e a conta de laboratório.
- O script da campanha contém autenticação do guest. O valor não foi copiado para este pacote.
- Os zips de resultado não contêm o executável da amostra. Contêm JSON, transcript e CSV.
- Dois pacotes contêm artefatos produzidos pela amostra no guest, inclusive uma nota de resgate em um deles.
- Não publicar os zips originais sem revisão. Esta auditoria não publicou arquivos.

## Versão local e publicada

O remoto local é `TOMWare.git`. A URL `tomware-hibrid-Pin` citada no pedido não é esse remoto. A branch publicada `phd-v2-framework` aponta para `0b7baa47848141da5e054f92ae6e56dcb2d6128e`. A árvore de trabalho local tem alterações não commitadas. Os resultados Dike não estão no Git.
