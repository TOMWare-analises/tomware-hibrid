# Auditoria das versões da Pintool

Classificação geral: **PARTIALLY_CONFIRMED**

## Identificadores

| Papel | SHA-256 | Relatórios | Evidência |
|---|---|---:|---|
| `TOMWare.dll` x64 | `F06BCC27645757F8C223057C22838110DCD0C738332EB6850235F2736939C1E5` | 1879 | hash atual do arquivo local e `protocol_freeze_3.2.0-scientific.json` |
| `TOMWare32.dll` x86 | `D8EA43EA009E284F017948C52489CB9EEB2AE07CA12CA7A937DFBF0802C89A4C` | 7796 | hash atual do arquivo local e o mesmo freeze |

Os dois hashes aparecem durante todo o período 2026-12-17 a 2026-12-26 UTC. Não há um corte temporal em que um hash substitua o outro.

## O que os hashes representam

O freeze registra esses dois hashes como os binários x64 e x86 da mesma campanha científica. Os arquivos locais atuais têm os mesmos hashes e timestamps de 2026-12-10. Isso confirma a identidade dos binários presentes hoje. Não confirma, por rebuild, que o código-fonte atual reproduz esses binários. O working tree tem alterações posteriores não commitadas.

Commit associado no freeze: `0b7baa47848141da5e054f92ae6e56dcb2d6128e`. Os relatórios da campanha Dike não gravam o commit. A correspondência commit-binário é **PARTIALLY_CONFIRMED**.

Data de compilação documental: timestamp dos arquivos DLL, 2026-12-10. Log de compilação da campanha: **NOT_AVAILABLE**.

## Distribuição

- Hash x86 `D8EA43EA...`: 7796 relatórios, todos com `arch_report=x86`.
- Hash x64 `F06BCC27...`: 1879 relatórios.
- Desses 1879, 522 estão rotulados x64, 8 `unknown`, 1 `0x200`, e 1348 estão rotulados x86.
- Os 1348 relatórios x86 com hash x64 são todos `SAMPLE_NOT_EXECUTABLE`. O orquestrador só seleciona `TOMWare32.dll` quando a amostra não é `SAMPLE_NOT_EXECUTABLE`. Nesses casos a Fase 2 não executa a Pintool, e o hash gravado é o da DLL padrão x64.

## Agregação

Os dois hashes não são duas versões sucessivas da mesma DLL. São builds de arquitetura, mais um hash padrão gravado quando a execução dinâmica foi pulada.

É metodologicamente aceitável agregar os resultados somente com estratificação por arquitetura e com a ressalva de que 1348 registros x86 não executaram a Pintool x86. Overhead comparável: 1357 pares com hash x86 e 73 pares com hash x64.

Não há documentação de troca de compilador, dependência ou protocolo no meio da campanha Dike. O protocolo gravado é `3.2.0-scientific` em todos os 9675 relatórios. A equivalência funcional bit a bit entre as builds x86 e x64 não foi verificada nesta auditoria.

Limitação a declarar: o hash da Pintool, sozinho, não identifica a arquitetura executada quando a Fase 2 foi pulada.
