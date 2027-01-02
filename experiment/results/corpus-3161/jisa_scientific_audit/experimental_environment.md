# Ambiente experimental

Somente registros existentes. A máquina atual da auditoria não foi usada para preencher lacunas da campanha.

## Host

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Sistema operacional | NOT_AVAILABLE | NOT_AVAILABLE | nenhum relatório da campanha Dike registra o host |
| Versão e build | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Processador | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Núcleos | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Memória RAM | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Armazenamento | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Virtualização | VMware Workstation, caminho `C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe` | PARTIALLY_CONFIRMED | `run_dike_pilot_isolated.ps1` |
| Versão do VMware | NOT_AVAILABLE | NOT_AVAILABLE | versão não gravada nos artefatos lidos |

## Máquina virtual

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Sistema | Windows, guestOS `windows9-64` | CONFIRMED | VMX atual `TOMWare-Win10-x64.vmx` |
| Build observada no guest | Microsoft Windows NT 10.0.19045.0 | CONFIRMED | `terminal_output.txt` do primeiro pacote benigno `002ce0d28ec990aa` |
| Arquitetura | x64 | CONFIRMED | VMX `guestOS` e nome da VM |
| RAM | 8192 MB | CONFIRMED | VMX `memsize` |
| vCPU | 4 | CONFIRMED | VMX `numvcpus` |
| Snapshot | `tomware_v3_ready` | CONFIRMED | script da campanha e `run_one.ps1` |
| Restauração | stop hard, `revertToSnapshot`, start, antes de cada amostra | CONFIRMED | `run_dike_pilot_isolated.ps1` |
| Isolamento | `ethernet0.present = FALSE`; pastas compartilhadas ausentes no VMX lido | CONFIRMED para o VMX atual | VMX e script, que aborta se a regra falhar |
| Conta guest | conta de laboratório registrada nos transcripts | CONFIRMED | transcript; valor de senha omitido deste pacote |

A política `docs/LABORATORY_ISOLATION_POLICY.md` descreve a mesma VM, mas a verificação direta ali datada é 2026-12-10, anterior à campanha Dike. O VMX atual confirma a configuração no momento desta auditoria. Não há um dump do VMX dentro de cada zip.

## Software

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Intel Pin | 3.28; `pin.exe` SHA-256 `920A730ABAC4E30D13F2ED75C92F0538FB53FD85273C40B64991A89DCE0BB819` | CONFIRMED | hash em todos os 9675 relatórios e hash atual de `pin\pin.exe`; `pin\README` identifica Pin 3.28 |
| Build completa do Pin | pacote local `pinadx-vsextension-3.28.98749-g6643ecee5` presente no diretório `pin` | PARTIALLY_CONFIRMED | nome do arquivo local; os relatórios gravam o hash, não o número 98749 |
| TOMWare.M | hashes x64 e x86 acima | CONFIRMED para os binários | freeze e arquivos locais |
| Compilador | toolset `v142` no `TOMWare.vcxproj` | PARTIALLY_CONFIRMED | projeto atual; versão exata do compilador usada em 2026-12-10 não está em log |
| Visual Studio | NOT_AVAILABLE como versão completa | NOT_AVAILABLE | apenas o toolset do projeto |
| Python da campanha | NOT_AVAILABLE | NOT_AVAILABLE | transcript do guest não registra a versão |
| Python desta auditoria | 3.12.10 | não é dado da campanha | usado só para ler artefatos |
| Protocolo | `3.2.0-scientific` | CONFIRMED | 9675 relatórios |
| Commit | `0b7baa47848141da5e054f92ae6e56dcb2d6128e` no freeze | PARTIALLY_CONFIRMED | freeze JSON; ausente dos relatórios Dike |
| Repositório remoto local | `https://github.com/TOMWare-analises/TOMWare.git` | CONFIRMED para o remoto configurado | `git remote -v` |
| URL citada no pedido | `https://github.com/TOMWare-analises/tomware-hibrid-Pin` | REQUIRES_AUTHOR_CLARIFICATION | não é o remoto local |

Dependências Python da campanha: NOT_AVAILABLE. O guest usa `C:\TOMWare\python\python.exe`, sem versão gravada no relatório.
