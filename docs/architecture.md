# Arquitetura — Analisador de Links Suspeitos

## Visão geral

Ajuda a identificar sinais de phishing e golpes em links antes de clicar.
MVP funcional em um único arquivo `src/main.py`, somente biblioteca padrão
do Python 3.10+ (testado em 2026-12-17). A análise é **100% offline**: a URL
é tratada só como texto — nada é acessado, baixado ou resolvido via DNS.

## Componentes

- **Entrada**: `argparse` em português; URLs posicionais (várias), arquivo
  com uma URL por linha (`--arquivo`, `#` comenta), `--exemplo` com URLs
  fictícias, `--formato texto|json`, `--saida` e `--falhar-se-risco`.
- **Núcleo**: `analisar_url(url)` devolve dicionário com host, domínio
  principal aproximado, pontuação 0–100, nível (baixo/médio/alto/muito
  alto), lista de motivos (sinal, pontos, explicação em português) e
  recomendação. URL vazia/sem host levanta `ValueError` com mensagem clara.
- **Sinais** (cada um soma pontos): esquema http/incomum/ausente, `@` na
  autoridade, porta incomum/inválida, IP como host (`ipaddress`), punycode
  `xn--`, caracteres não-ASCII no host (homógrafo), subdomínios/hífens em
  excesso, TLD de risco (lista embutida), encurtador conhecido (lista
  embutida), imitação de marca, palavras-isca, URL longa, trechos `%XX`.
- **Imitação de marca**: lista pequena marca → domínios oficiais. Sinaliza
  se o nome da marca aparece no host fora do domínio oficial — incluindo
  normalização leetspeak (`g00gle` → `google`) — ou se algum rótulo está a
  distância de edição 1–2 da marca (`distancia_edicao`, Levenshtein
  próprio). Domínio oficial (e seus subdomínios) não gera o sinal.
- **Domínio principal**: aproximação pelas últimas 2 partes, ou 3 para
  sufixos compostos conhecidos (`com.br`, `gov.br`, `co.uk` etc.).
- **Saída**: `formatar_texto()` legível com motivos e lembrete de que é
  heurística; JSON estruturado para automação. Códigos de saída: 0 normal,
  1 com `--falhar-se-risco` e risco alto/muito alto, 2 em erro.

## Fluxo

```text
URL(s) como texto -> urlparse (sem rede) -> sinais pontuados
                  -> pontuação/nível/motivos -> texto ou JSON
```

## Limites

Heurística de texto: sem acesso ao link não há conteúdo de página,
certificado, idade de domínio nem lista de bloqueio. Listas de marcas,
encurtadores e TLDs são pequenas e embutidas. Ver "Limites honestos" no
README.

## Princípios

- Menor fluxo completo, testável sem rede (21 testes).
- Nunca acessar o link analisado — segurança por desenho.
- Explicar cada ponto somado; nunca prometer que um link é seguro.
- Nenhum dado sai do computador.
