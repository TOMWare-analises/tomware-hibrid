# TOMWare.M — Mitigating Anti-Instrumentation Techniques in DBI Environments

**TOMWare.M** (*Transparency and Overhead Measurement for Malware*) is a modular Intel **Pin** pintool plus hybrid orchestrator for Windows **x64/x86**. It applies a **policy layer** (hide / pass / record) for anti-DBI transparency across **19** taxonomy leaves and partial anti-VM surfaces, with wall-clock overhead reporting.

Repository: [https://github.com/TOMWare-analises/TOMWare](https://github.com/TOMWare-analises/TOMWare)

Este README é o guia do framework híbrido na branch `phd-v2-framework`. A branch `main` é a árvore antiga (campanhas JCVHT / Access) e **não** contém `framework/`.

A pesquisa e a execução são **somente Windows**. O Pin MSVC, o Visual Studio, as DLLs e os `.exe` não rodam em Linux nem em macOS. Use Windows 10/11 x64, de preferência a VM do laboratório.

**Comece pelo passo a passo Windows:** [Como rodar o framework](#como-rodar-o-framework-passo-a-passo).

---

## 1. Structure of this README / repository

| Path | Role |
|------|------|
| `TOMWare/` | Pintool C++ sources (`TOMWare.vcxproj`) — [TOMWare/README.md](TOMWare/README.md) |
| `framework/` | Hybrid orchestrator + static triage — [framework/README.md](framework/README.md) |
| `pin/` | Unpack Intel Pin 3.28 here — [pin/README.md](pin/README.md) |
| `docs/` | SBSeg docs (getting started, claims, architecture, modules, security, related work) |
| `experiment/` | Oracles, protocol, **published** tables under `experiment/results/` |
| `samples/` | Benign / infected corpus (infected: VM only) |
| `EmptyPinTool/` / `FidelityProbe/` | Baseline ladder / fidelity counters |

Nested `TOMWare/TOMWare` is the VS project, not a second clone.

---

## 2. Seals considered (SBSeg CTA)

| Seal | Scope in this artifact |
|------|-------------------------|
| **D** | Stable repo + this README section order |
| **F** | Dependencies, install, [minimal test](#7-minimal-test) |
| **S** | Modular sources + [TOMWare/README.md](TOMWare/README.md), [docs/MODULES.md](docs/MODULES.md) |
| **R** | Claims ↔ commands in [docs/CLAIMS.md](docs/CLAIMS.md) |

---

## 3. Basic information

| Layer | Spec |
|-------|------|
| Host | VT-x/AMD-V; ≥16 GB RAM recommended |
| Guest VM | Windows 10/11 **x64**; ≥4 vCPU; 6–8 GB RAM; snapshot per sample |
| Runtime | Pin **3.28.98749** MSVC; `TOMWare.dll` / `TOMWare32.dll` |
| Entry knobs | `-ms` / `-mt` / `-mo` / `-da` (v2); legacy `-dd/-de/-dp/-dm/-do` for ablation |

Architecture (Pin motor vs policy DLL vs orchestrator): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 4. Dependencies

| Dependency | Version / note |
|------------|----------------|
| Intel Pin | **3.28.98749** MSVC Windows → `pin\pin.exe` |
| Visual Studio | 2019/2022, toolset **v142**, Windows SDK ≥ 10.0.19041 (to build) |
| Python | **3.x** (`framework/tomware_orchestrator.py`) |
| Hypervisor | VMware / VirtualBox (malware isolation) |

Optional installer mirror: [Google Drive — Installers](https://drive.google.com/drive/folders/18bq-fFzjVcBa1-KuJIoL5KAmS_AHkAtB?usp=sharing). Prefer official Pin/VS downloads when possible.

CI builds DLLs: `.github/workflows/build-and-validate-v2.yml` (artifact `tomware-v2-win64-artifacts`).

---

## 5. Security

Isolated VM; **no network** for infected samples; AMSI/AV are **out of** anti-DBI scope. Details: [docs/SECURITY.md](docs/SECURITY.md).

O primeiro teste deste guia usa só o oráculo benigno `EvasiveMalwareSim.exe`. Amostra de `samples/infected/` só na VM isolada, sem rede.

---

## 6. Installation

A instalação completa, na ordem em que o framework exige, está em [Como rodar o framework](#como-rodar-o-framework-passo-a-passo). Resumo:

```powershell
git clone -b phd-v2-framework https://github.com/TOMWare-analises/TOMWare.git
cd TOMWare
# 1. Descompacte o Pin 3.28 em pin\  (os cabeçalhos do Pin são necessários para compilar)
# 2. Compile TOMWare.dll em Release | x64
# 3. Compile EvasiveMalwareSim.exe — este .exe não vem no git
```

`git clone` sem `-b phd-v2-framework` baixa `main`, que não tem o orquestrador.

---

## 7. Minimal test

O teste mínimo é o passo 8 do [passo a passo](#como-rodar-o-framework-passo-a-passo): orquestrador sobre `EvasiveMalwareSim.exe`, sem malware.

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

Antes desse comando, `EvasiveMalwareSim.exe` precisa ter sido compilado. O arquivo não está no repositório.

---

## Como rodar o framework, passo a passo

O framework faz duas fases sobre um PE Windows: triagem estática e, em seguida, duas rodadas dinâmicas (Pin sem contramedida, depois Pin com a política TOMWare). O ponto de entrada é `framework/tomware_orchestrator.py`.

Faça todos os passos no **Windows 10/11 x64**. Abra o **PowerShell** na raiz do repositório. Compile no Visual Studio ou no **x64 Native Tools Command Prompt for VS 2022**. O Pin, as DLLs e os oráculos `EvasiveMalwareSim` / `TestTaxonomySuite` **não** estão no git.

O `pin.exe` e o `TOMWare.dll` são binários Windows. A execução da pesquisa fica no PowerShell do Windows.

### Passo 1 — Clonar a branch do framework

```powershell
git clone -b phd-v2-framework https://github.com/TOMWare-analises/TOMWare.git
cd TOMWare
```

Confirme que o orquestrador está na árvore:

```powershell
Test-Path .\framework\tomware_orchestrator.py
Test-Path .\framework\tomware_static_triage.py
```

Os dois devem devolver `True`.

### Passo 2 — Descompactar o Intel Pin 3.28

Baixe o kit **Pin 3.28.98749 MSVC** para Windows e descompacte o conteúdo direto em `pin\`, de modo que exista `pin\pin.exe`. Detalhe: [pin/README.md](pin/README.md).

```powershell
Test-Path .\pin\pin.exe
```

Faça isto **antes** de compilar. O projeto `TOMWare.vcxproj` inclui os cabeçalhos de `pin\`.

### Passo 3 — Conferir o Python 3 no Windows

No PowerShell:

```powershell
py -3 --version
```

Se `py` não existir, use `python --version`. O comando dos passos seguintes é `py -3`. O orquestrador usa só a biblioteca padrão. Não há `requirements.txt`. Instale o Python 3 para Windows se nenhum dos dois comandos responder.

### Passo 4 — Compilar `TOMWare.dll` (x64)

Abra `TOMWare.sln` no Visual Studio, mantenha o toolset **v142** se o IDE oferecer atualização, escolha **Release | x64** e compile.

Pela linha de comando, com o MSBuild da instalação do Visual Studio:

```powershell
& "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  TOMWare.sln /p:Configuration=Release /p:Platform=x64
```

Se o Visual Studio não for a edição Community, troque o caminho do `MSBuild.exe`. O projeto grava a DLL em:

```text
x64\Release\TOMWare.dll
```

```powershell
Test-Path .\x64\Release\TOMWare.dll
```

Uma DLL recompilada **não** é a DLL das campanhas legadas (prefixo SHA-256 `4BBC6270`). Para o framework híbrido, use a DLL que você acabou de gerar, ou a do artefato de CI abaixo.

### Passo 5 — Compilar `TOMWare32.dll` (só para amostra x86)

Pule este passo no primeiro teste x64.

```powershell
& "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  TOMWare.sln /p:Configuration=Release /p:Platform=x86
New-Item -ItemType Directory -Force -Path .\x86\Release | Out-Null
Copy-Item .\Win32\Release\TOMWare.dll .\x86\Release\TOMWare32.dll -Force
Test-Path .\x86\Release\TOMWare32.dll
```

A solução mapeia `Release | x86` para a plataforma `Win32` do projeto. O arquivo de saída do build é `Win32\Release\TOMWare.dll`; o orquestrador procura `x86\Release\TOMWare32.dll`.

### Passo 6 — Compilar o oráculo do primeiro teste

`experiment\apps\oracles\EvasiveMalwareSim.exe` **não** vem no git. Abra o **x64 Native Tools Command Prompt for VS 2022**, entre na raiz do repositório e compile:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\EvasiveMalwareSim\EvasiveMalwareSim.cpp /Fe:experiment\apps\oracles\EvasiveMalwareSim.exe /link psapi.lib winmm.lib advapi32.lib iphlpapi.lib
```

```powershell
Test-Path .\experiment\apps\oracles\EvasiveMalwareSim.exe
```

Esse binário é um simulador de laboratório, não uma amostra de malware. Pode rodar no host para validar a instalação.

Para o teste de taxonomia (passo 10), compile também, no mesmo prompt:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\TestTaxonomySuite\TestTaxonomySuite.cpp /Fe:experiment\apps\oracles\TestTaxonomySuite.exe /link psapi.lib winmm.lib
```

### Passo 7 — Conferir os quatro arquivos

Na raiz do repositório:

```powershell
@(
  ".\pin\pin.exe",
  ".\x64\Release\TOMWare.dll",
  ".\experiment\apps\oracles\EvasiveMalwareSim.exe",
  ".\framework\tomware_orchestrator.py"
) | ForEach-Object { "$_ -> $(Test-Path $_)" }
```

Os quatro têm de sair `True`. Se algum sair `False`, o orquestrador aborta no passo 1 da execução com código 2.

Alternativa ao build local: o workflow `.github/workflows/build-and-validate-v2.yml` publica o artefato `tomware-v2-win64-artifacts` com as duas DLLs e os oráculos compilados. Copie `TOMWare.dll` para `x64\Release\` e `EvasiveMalwareSim.exe` para `experiment\apps\oracles\`.

### Passo 8 — Primeira execução do framework

Ainda na raiz, em PowerShell:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

O que o programa faz, nesta ordem:

1. Confere se a amostra, o `pin.exe` e a DLL existem.
2. Faz a triagem estática do PE (arquitetura, entropia, indícios de packer) e recomenda `-ms` / `-mt` / `-mo`.
3. Escolhe os módulos. Sem `--modules`, usa a recomendação da triagem; se não houver recomendação, ativa os três.
4. **Rodada 1:** Pin com a DLL e só `-q` (módulos desligados).
5. **Rodada 2:** Pin com os módulos escolhidos, mais `-mc` e `-mcf` para a telemetria.
6. Cruza os gates do oráculo, imprime o overhead de wall-clock e grava o relatório.

Cada rodada tem timeout padrão de **30 segundos**. Para mudar:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results `
  --timeout 60
```

### Passo 9 — Ler o resultado

Com `--sample-args="--profile packer"`, os arquivos desta execução são:

```text
hybrid_results\EvasiveMalwareSim_packer_hybrid_report.json
hybrid_results\EvasiveMalwareSim_packer_phase2_events.json
```

No relatório, leia `overhead_wall_clock` (tempo de laboratório da rodada 1 contra a rodada 2) e `evasion_verdict`. O wall-clock do laboratório não é o relógio virtual que a amostra vê sob `-mo`.

Sinal de primeira execução concluída: as duas rodadas terminam, o terminal grava o relatório e o processo sai com código 0. Código de saída:

| Código | Significado |
|--------|-------------|
| 0 | Rodadas concluídas, stdout do oráculo legível, telemetria presente |
| 2 | Caminho de amostra, Pin ou DLL inexistente |
| 3 | Falha na triagem estática |
| 4 | Amostra x86 e `TOMWare32.dll` não encontrada |
| 5 | Token desconhecido em `--modules` |
| 10 | Timeout na rodada 1 ou na rodada 2 |
| 11 | Código de saída inesperado do Pin ou do processo |
| 12 | Stdout do oráculo sem `PROFILE` / `PAYLOAD` |
| 13 | Arquivo de telemetria `-mcf` ausente depois da rodada 2 |

Não copie para o artigo um tempo ou um veredito que esta execução não imprimiu.

### Passo 10 — Outras execuções do mesmo framework

Só módulo estrutural, perfil anti-VM do oráculo:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile antivm" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --modules="Transp-Structural" `
  --out-dir .\hybrid_results
```

`--modules` aceita `Transp-Structural`, `Transp-Temporal`, `Overhead`, ou `-ms`, `-mt`, `-mo`, `-da`. `-da` liga os três módulos v2.

Amostra x86, depois do passo 5. No prompt **x86 Native Tools Command Prompt for VS 2022**:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\EvasiveMalwareSim\EvasiveMalwareSim.cpp /Fe:experiment\apps\oracles\EvasiveMalwareSim32.exe /link psapi.lib winmm.lib advapi32.lib iphlpapi.lib
```

Depois:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim32.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --tomware-dll32 .\x86\Release\TOMWare32.dll `
  --out-dir .\hybrid_results32
```

Smoke da taxonomia, sem o orquestrador, depois de compilar `TestTaxonomySuite.exe`:

```powershell
.\pin\pin.exe -t .\x64\Release\TOMWare.dll -da -q -- .\experiment\apps\oracles\TestTaxonomySuite.exe
```

### Passo 11 — Amostra real, só na VM

Não execute `samples/infected/` em host com rede. Na VM isolada, sem rede, com snapshot limpo:

1. Extraia o `.zip` com a senha em `samples\infected\password.txt`.
2. Restaure o snapshot entre uma amostra e a seguinte.
3. Rode o mesmo orquestrador, trocando `--sample` pelo `.exe` extraído e omitindo `--sample-args` se a amostra não recebe argumentos.
4. Se a rodada estourar os 30 segundos padrão, repita com `--timeout` maior e registre o valor usado.
5. Copie `hybrid_results\` para fora da VM **antes** de restaurar o snapshot.

Amostra benigna versionada, exemplo de caminho:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\samples\benign\4D6937E8D7D58CD1D9224A11E48549A08505836EFABD6FED17A67D42466265BB.exe `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

As tabelas já publicadas das campanhas JCVHT e Access continuam em `experiment\results\`. Elas não são a saída deste orquestrador. Não misture essas células com um `*_hybrid_report.json` novo.

### Pacotes zip

Amostras e resultados deste checkout estão organizados em [`archive/`](archive/README.md):

* `archive/samples/` — benignos JCVHT e os zips infectados, em dois volumes
* `archive/results/` — corpus 17+14, oráculos, campanha de 9 000 e o estrato de amostras de 2026-12-18
* `archive/corpus/freeze_3133_hashes.csv` — lista de hashes do freeze
* `archive/SHA256SUMS.txt` — hashes dos pacotes

Extração no Windows: [archive/README.md](archive/README.md). O freeze N=3133 e os binários das 3161 amostras não estão neste checkout; a lista de hashes não substitui esses arquivos.

---

## 8. Experiments

Principal claims (19/19 `-da`, orthogonality, 0% FP, dual-arch, overhead wall-clock, anti-VM under `-ms`): **[docs/CLAIMS.md](docs/CLAIMS.md)**.

Related work (pinVMShield, Park & Park, Arancino BLOQUEIO): [docs/RELATED_WORK.md](docs/RELATED_WORK.md).

### Legacy campaigns

Historical JCVHT / Access measured tables remain under [`experiment/results/`](experiment/results/). Campaign DLL SHA-256 prefix **`4BBC6270`** (not in git). **Do not change** `SkewMask.cpp`. Do not mix 31-PE / 10 s cells with the 100-PE / 9 000-run campaign. See [`experiment/README.md`](experiment/README.md).

---

## 9. License

Academic / research distribution — see [`LICENSE`](LICENSE). Intel Pin has its own license under `pin/licensing/` after unpack.
