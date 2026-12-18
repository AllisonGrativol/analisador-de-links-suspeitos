# Analisador de Links Suspeitos

![Analisador de Links Suspeitos](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Analisador de Links Suspeitos" width="120"></p>

Ajuda a identificar sinais de phishing e golpes em links antes de clicar — analisando **só o texto da URL, 100% offline**.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 21 testes automatizados passando, análise offline do texto do link (nunca acessa a URL).

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, feita para você avaliar links que **recebeu** (mensagem, e-mail, rede social) antes de clicar. Ela **nunca acessa, baixa, resolve ou abre** o link analisado: examina apenas o texto da URL, no seu computador, sem enviar nada para ninguém. Não coleta credenciais, não explora nada e não burla proteção alguma.

E o aviso mais importante: é uma **heurística**. Pontuação baixa **não garante** que um link é seguro (golpe bem-feito pode passar), e pontuação alta não prova que é golpe (pode ser falso positivo). Na dúvida, não clique: acesse o serviço pelo app oficial ou digitando o endereço você mesmo.

## O que ela faz

Para cada URL, procura sinais clássicos de golpe e soma uma pontuação de risco (0–100: baixo, médio, alto, muito alto), sempre listando os motivos:

- **Esquema**: `http://` sem criptografia, esquema incomum ou link sem esquema.
- **Destino disfarçado**: IP no lugar de domínio, `@` na URL (o navegador ignora o que vem antes dele), porta incomum, subdomínios em excesso, hífens em excesso.
- **Imitação de marca**: nome de marca conhecida (Google, Nubank, Itaú, Correios, WhatsApp etc. — lista pequena embutida) fora do domínio oficial, inclusive com troca de letras por números (`g00gle`) e quase-igualdade por distância de edição (`goggle`).
- **Homógrafos**: domínio em punycode (`xn--...`) ou com letras de outro alfabeto.
- **Encurtadores conhecidos** (bit.ly, tinyurl, t.co...): o destino real está escondido — e a ferramenta **não** o revela, porque não acessa o link.
- **Finais de domínio de risco** (`.xyz`, `.top`, `.click`...), **palavras-isca** (`login`, `premio`, `urgente`, `senha`, `pix`...), URL muito longa e muitos caracteres codificados (`%XX`).

Aceita **várias URLs** de uma vez ou um **arquivo** com uma por linha (`--arquivo`), saída em **texto** ou **JSON** (`--formato`), gravar em arquivo (`--saida`) e `--falhar-se-risco` para scripts (código de saída 1 se algum link tiver risco alto/muito alto; 2 em erro de uso/URL inválida).

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/analisador-de-links-suspeitos.git
cd analisador-de-links-suspeitos
python3 src/main.py --help
```

## Uso

### 1. Exemplo de demonstração (URLs fictícias)

```bash
python3 src/main.py --exemplo
```

Saída real:

```text
URL: https://www.google.com/
  Domínio principal: google.com
  Risco: BAIXO (0/100)
  Sinais encontrados: nenhum
  Recomendação: Poucos sinais de golpe no texto do link — mas isso NÃO garante segurança. Confira o domínio antes de informar senha ou dados.
URL: http://g00gle-login-premio.xyz/verificar-senha
  Domínio principal: g00gle-login-premio.xyz
  Risco: MUITO ALTO (84/100)
  Sinais encontrados:
    - [sem criptografia (http) +15] usa http:// em vez de https://: o tráfego não é criptografado
    - [final de domínio de risco +15] domínio termina em .xyz, final barato/grátis muito usado em golpes
    - [imitação de marca +30] o domínio cita 'google', mas o domínio principal é 'g00gle-login-premio.xyz', que não é o oficial da marca
    - [palavras-isca +24] termos típicos de golpe no link: login, premio, senha, verificar
  Recomendação: NÃO clique e não informe dados. Se a mensagem diz ser de uma empresa, fale com ela pelo canal oficial.
URL: https://bit.ly/3ExemploFicticio
  Domínio principal: bit.ly
  Risco: MÉDIO (20/100)
  Sinais encontrados:
    - [link encurtado +20] bit.ly é um encurtador: o destino real está escondido e esta análise não o revela (não acessamos o link)
  Recomendação: Cautela: confira o domínio principal com atenção e prefira o canal oficial antes de informar qualquer dado.

Lembrete: análise offline do texto do link (nada foi acessado). É uma heurística — pontuação baixa não garante segurança.
```

### 2. Analisar links que você recebeu

```bash
# Cole o link entre aspas (evita que o terminal interprete caracteres como &)
python3 src/main.py "https://link-que-voce-recebeu.example/entrar"
python3 src/main.py "https://um.example" "http://outro.example/login"
```

### 3. Vários links de um arquivo, saída em JSON

```bash
# links.txt: uma URL por linha, linhas com # são comentários
python3 src/main.py --arquivo links.txt --formato json --saida relatorio.json
```

## Testes

21 testes com `unittest` (biblioteca padrão), **sem rede** — a análise é offline por desenho; cobrem link legítimo, imitação de marca (leet, subdomínio e distância de edição), IP, `@`, encurtador, punycode, erros e a CLI:

```bash
python3 -m unittest discover -s tests -v
# Ran 21 tests ... OK
```

## Limites honestos

- **Heurística de texto, não veredito**: não acessa o link, não vê o conteúdo da página, não checa certificado, idade do domínio nem listas de bloqueio. Um golpe num domínio "limpo" pode pontuar baixo; um link legítimo estranho pode pontuar alto.
- A lista de marcas, encurtadores e TLDs de risco é pequena e embutida no código — marca fora da lista não é detectada como imitação.
- Encurtador só é sinalizado como "destino escondido"; o destino real continua desconhecido (de propósito: nada é acessado).
- O domínio principal é uma aproximação (últimas 2–3 partes); sufixos públicos exóticos podem confundir a leitura.
- Serve para **decidir não clicar** e aprender os sinais — nunca como prova de que um link é seguro.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 21 testes, sem rede
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (`--exemplo`)
- [x] Revisar segurança, privacidade e limites (offline, sem acessar o link)
- [ ] Ampliar listas de marcas/encurtadores (arquivo de configuração)
- [ ] Explicação didática opcional de cada sinal (`--explicar`)

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Analisador de Links Suspeitos.

Repositório: https://github.com/AllisonGrativol/analisador-de-links-suspeitos
O que ela é: Ajuda a identificar sinais de phishing e golpes em links antes de clicar.
Topics do projeto: python, cybersecurity, phishing, url-analysis, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
