# Análise estatística

Unidade: amostra. Pares temporalmente comparáveis: 1430.

## Overhead

Mediana da razão T_R2/T_R1: 4.0147.
Intervalo bootstrap percentil 95% da mediana: 3.9117 a 4.0953.
Média: 3.9402. Mínimo: 0.3549. Máximo: 14.2710.
Duas razões são menores que 1. Nenhum outlier foi removido.

Essas métricas descrevem somente os pares `NORMAL_EXIT`/`NORMAL_EXIT`. Não descrevem as 9675 coletas nem as 9952 linhas do manifesto.

## Pressupostos

### McNemar

Desfecho binário pareado: `NORMAL_EXIT` versus qualquer outro estado, nas 8316 amostras em que a Fase 2 não foi pulada por `SAMPLE_NOT_EXECUTABLE`.

Pares discordantes: R1 normal e R2 não normal = 216; R1 não normal e R2 normal = 1158.
Estatística com correção de continuidade: 644.4549. p = 3.589832655398927e-142.

O teste foi calculado porque o desenho é pareado e binário. A ordem foi sempre R1 e depois R2, sem randomização. O resultado mede assimetria marginal de encerramento normal. Não demonstra que a contramedida causou a mudança.

### Stuart-Maxwell

Estados ausentes nos pares lançados foram omitidos: SAMPLE_NOT_EXECUTABLE.
Estados usados: NORMAL_EXIT, APPLICATION_CRASH, IDLE_STOP, HARD_TIMEOUT, NOT_LAUNCHED, TELEMETRY_FAILURE.
Estatística: 1399.7260. gl = 5. p = 1.5782502403042594e-300.
Nota do cálculo: nenhuma.

`TELEMETRY_FAILURE` ocorre uma vez, só em R2. Essa célula esparsa limita a aproximação. Se a covariância for singular, o teste não é interpretado. O teste, quando calculável, avalia homogeneidade marginal dos estados. Não avalia causalidade.

### Wilcoxon pareado

Não aplicado. A assimetria das diferenças T_R2-T_R1 nos pares comparáveis é -7.5243. O pressuposto de simetria da diferença não se sustenta. A comparação pareada fica descrita pela mediana da diferença e pelo intervalo bootstrap.

### Bootstrap pareado

Usado para intervalos de 95% da mediana e da média, com 4000 reamostragens e semente 20270101. O bootstrap reamostra pares, preservando o pareamento.

### Tamanho de efeito

O tamanho de efeito temporal reportável é a mediana da razão e a mediana da diferença, com intervalo bootstrap. Não se converte p-valor em tamanho de efeito.

## Viés de seleção

Os pares comparáveis são 1430 de 9675 relatórios. Eles exigem encerramento normal nas duas rodadas. Amostras residentes, que terminam em idle, timeout ou crash, ficam fora da métrica temporal. A mediana  4.0147 não pode ser lida como overhead do corpus inteiro.
