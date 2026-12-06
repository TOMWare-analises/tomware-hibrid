# TOMWare.M — Plano futuro: documentação estilo Pin + 4 selos SBSeg CTA

**Status:** **APPLIED** (user authorized 2026-12-06). Landing + `docs/` SBSeg set written; experiment evidence retained.

**Objetivo:** deixar o repositório utilizável por outros cientistas (entrada clara, pouca burocracia), no espírito da [página do Intel Pin](https://www.intel.com/content/www/us/en/developer/articles/tool/pin-a-dynamic-binary-instrumentation-tool.html), e alinhado aos requisitos do CTA SBSeg (SeloD / SeloF / SeloS / SeloR).

**Referência CTA:** [Instruções de submissão SBSeg’25](https://doc-artefatos.github.io/sbseg2025/subinstrucoes.html).

---

## 1. Modelo mental do Pin (o que copiar)

A landing do Pin é curta:

1. O que é  
2. Download  
3. Licença  
4. Manual do usuário  
5. Tutoriais  
6. Suporte  

O detalhe fica no *User Manual*, não na primeira tela. O cientista não desiste no README.

---

## 2. Requisitos SBSeg CTA (4 selos)

| Selo | Nome | Exige |
| :--- | :--- | :--- |
| **D** | Disponíveis | Repo estável + README com **todas** as seções mínimas |
| **F** | Funcionais | Dependências, versões, ambiente, instalação, **1 teste mínimo** |
| **S** | Sustentáveis | Código modular + doc mínima (arquivos/funções/APIs) + reivindicações localizáveis no artefato |
| **R** | Reprodutíveis | Passos/scripts para as **reivindicações principais** do artigo (tempo e recurso esperados) |

### Seções obrigatórias do README.md (nessa ordem)

1. Título + resumo (objetivo do artefato + título/resumo do artigo)  
2. Estrutura do README / organização do repositório  
3. Selos considerados  
4. Informações básicas (ambiente HW/SW)  
5. Dependências (versões explícitas)  
6. Preocupações com segurança  
7. Instalação  
8. Teste mínimo  
9. Experimentos (uma subseção por reivindicação)  
10. LICENSE  

**Nota CTA:** validar em VM limpa seguindo *somente* o README antes de submeter.

---

## 3. Diagnóstico atual (não alterar agora)

- O `README.md` raiz já tem muitas seções no espírito SBSeg, mas está **pesado de campanha legada** (hashes `4BBC6270`, JCVHT/Access, avisos “não mude SkewMask”, dois mundos misturados).  
- Isso afasta usuário novo e confunde o CTA.  
- O estado vivo em `phd-v2-framework` (híbrido, `-ms` / `-mt` / `-mo`, dual-arch x64/x86, orquestrador, anti-VM parcial) ainda **não** é o caminho feliz de entrada do README.

---

## 4. Organização alvo de arquivos (quando autorizar)

```
README.md                 ← curto, molde SBSeg, 1 caminho feliz (VM Windows + Pin 3.28)
docs/
  SBSEG_GITHUB_PLAN.md    ← este arquivo (plano)
  GETTING_STARTED.md      ← estilo Pin: ~15 min até o primeiro [✓]
  ARCHITECTURE.md         ← motor Pin vs camada de política TOMWare.M
  MODULES.md              ← -ms / -mt / -mo, knobs, cobertura
  EXPERIMENT_PROTOCOL.md  ← A/B Pin nativo vs Pin+política; tempo/memória; checklist de canais
  CLAIMS.md               ← reivindicações do artigo ↔ comando ↔ resultado esperado (SeloR)
  RELATED_WORK.md         ← pinVMShield, Arancino, Park & Park
  SECURITY.md             ← VM isolada, AV, AMSI ≠ anti-DBI, samples infected
TOMWare/README.md         ← mapa dos .cpp (SeloS), sem repetir o root
framework/README.md       ← orquestrador + triagem estática
experiment/README.md      ← protocolo vivo; campanhas antigas apontadas como legado
```

Campanhas JCVHT / Access: manter evidência, mas **fora** do caminho feliz (ex.: `docs/legacy/` ou seção “Resultados históricos”).

---

## 5. Conteúdo do README “menos burocrático” (rascunho de mensagem)

1. **Uma frase:** pintool + orquestrador híbrido no Intel Pin para transparência anti-DBI (19 técnicas) e anti-VM parcial, Windows x64/x86.  
2. **Selos:** D+F+S+R (quando forem solicitados).  
3. **Instalação:** Pin 3.28 + `TOMWare.dll` / `TOMWare32.dll` (CI ou build) + Python 3 — sem SHA de campanha no topo.  
4. **Teste mínimo (SeloF):** `tomware_orchestrator.py` em `EvasiveMalwareSim` / `EvasiveMalwareSim32` → A/B + overhead no terminal.  
5. **Experimentos (SeloR):** 3–5 reivindicações, cada uma com comando, tempo, resultado esperado. Exemplos candidatos:  
   - `19/19` transparente com `-da` (x64 e x86)  
   - ortogonalidade `-ms` / `-mt` / `-mo`  
   - `0%` FP em benign (`CallerAttribution`)  
   - dual-arch automático  
   - overhead real Pin nativo vs TOMWare.M (tempo + memória)  
6. **Segurança:** lab isolado; malware real só offline; AMSI/AV ≠ veredito das 19 técnicas.  
7. **Legado:** link para campanhas antigas, não misturado com o caminho feliz.  
8. **Números no README:** só o que CI/VM mediram — nunca inventar.

---

## 6. Princípios (não engordar o GitHub)

- Landing curta; profundidade em `docs/`.  
- Um caminho feliz; avançado opcional.  
- Release com binários quando for publicar (análogo ao “Download” do Pin).  
- Não misturar knobs v1 (`-dd`/`-dp`/…) com v2 (`-ms`/`-mt`/`-mo`) na mesma tabela sem legenda.  
- Conceitos fixos a documentar: **motor (Pin)** vs **camada de política (TOMWare.M)** vs **orquestração (`tomware_orchestrator.py`)**.

---

## 7. Ordem de execução (só quando autorizar)

1. Rascunhar README no molde SBSeg (substituir o bloco “Reproduce” legado no topo).  
2. Escrever `docs/GETTING_STARTED.md` + `docs/CLAIMS.md`.  
3. Mapas `TOMWare/README.md` + `framework/README.md` (SeloS).  
4. Arquivar/apontar campanhas antigas sem apagar evidência.  
5. Tag/release no GitHub + teste em **VM limpa só com o README**.  
6. (Opcional) apêndice CTA se houver recurso privado (VM snapshot, Drive, etc.).

---

## 8. Conceitos já acordados (para a doc futura)

- **Camada de política:** decide o que esconder / deixar passar / registrar; não é segundo motor.  
- **Protocolo A/B:** Rodada 1 Pin nativo; Rodada 2 Pin + política; anotar tempo, memória, exit, JSON, canal, causa de morte (evasão vs AV).  
- **Checklist de canais** (malware ↔ VM): CPUID, WinAPI, syscall, SMBIOS/firmware, WMI/MAC, ETW/AMSI, Heaven’s Gate — cobertos vs medidos vs fora de escopo.  
- **AMSI:** fora do escopo anti-DBI; interferência externa a anotar, não misturar com as 19 técnicas.

---

## 9. Contato / gatilho

**Aplicado** sob autorização explícita do usuário. Landing SBSeg + `docs/*` criados; evidência em `experiment/results/` preservada.
