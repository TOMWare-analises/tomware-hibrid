# Pacotes zip — amostras e resultados

Esta pasta guarda, em zip, o que **já está neste checkout**. A extração é no Windows.

Os zips de amostra infectada continuam com senha. A senha está em `samples\infected\password.txt`. Não execute esses arquivos fora da VM isolada.

## O que está aqui

| Arquivo | Conteúdo |
|---------|----------|
| `samples/benign-17-jcvht.zip` | 17 `.exe` benignos do pacote JCVHT, os mesmos de `samples/benign/` |
| `samples/infected-jcvht-part1.zip` | 2 zips infectados, os maiores |
| `samples/infected-jcvht-part2.zip` | os outros 13 zips infectados e `password.txt` |
| `results/jcvht-corpus-17-14.zip` | tabelas e PDFs de `experiment/results/corpus/` (17 benignos + 14 infectados) |
| `results/oracles.zip` | `experiment/results/oracles/` |
| `results/campaign-9000.zip` | `experiment/results/campaign/` |
| `results/sample-stratum-2026-12-18.zip` | estrato de amostras copiado do host Malware em 2026-12-18. **Não** inclui o freeze N=3133 nem a escada SPEC |
| `corpus/freeze_3133_hashes.csv` | 3133 SHA-256 do freeze (1972 benignos + 1161 malware). Só a lista de hashes |
| `SHA256SUMS.txt` | SHA-256 de cada arquivo desta pasta |

As pastas `samples/` e `experiment/results/` continuam no repositório, porque os scripts leem esses caminhos. Os zips são a cópia organizada do mesmo material.

## O que ainda não está neste checkout

Os resultados do freeze N=3133 estão no host Malware, em `C:\Users\laert\TOMWare\vm_results\corpus_isolated` (3251 zips, última escrita em 2026-12-15). Os binários das 3161 amostras do desenho do corpus também não estão nesta máquina. Esses arquivos não foram inventados nem substituídos pelo estrato de 2026-12-18.

## Extrair no Windows

Na raiz do repositório, no PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path .\archive\extracted | Out-Null
Expand-Archive -Force .\archive\samples\benign-17-jcvht.zip .\archive\extracted\benign
Expand-Archive -Force .\archive\results\jcvht-corpus-17-14.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\oracles.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\campaign-9000.zip .\archive\extracted\results
Expand-Archive -Force .\archive\results\sample-stratum-2026-12-18.zip .\archive\extracted\sample-stratum
```

Os dois volumes infectados:

```powershell
Expand-Archive -Force .\archive\samples\infected-jcvht-part1.zip .\archive\extracted\infected-pack
Expand-Archive -Force .\archive\samples\infected-jcvht-part2.zip .\archive\extracted\infected-pack
```

Cada `.zip` interno continua protegido. Na VM, sem rede, extraia com 7-Zip e a senha de `password.txt`.

Conferir um hash:

```powershell
Get-FileHash .\archive\results\oracles.zip -Algorithm SHA256
```

O valor tem de coincidir com a linha correspondente em `archive\SHA256SUMS.txt`.
