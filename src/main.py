#!/usr/bin/env python3
"""Analisador de Links Suspeitos — análise offline de URLs como texto.

Ferramenta educacional e defensiva: ela NUNCA acessa, baixa ou resolve o
link analisado. Só examina o texto da URL procurando sinais clássicos de
phishing/golpe (imitação de marca, encurtador, IP no lugar de domínio,
palavras-isca etc.) e devolve uma pontuação de risco com os motivos.

É uma heurística: pontuação baixa NÃO garante que um link é seguro, e
pontuação alta não prova que é golpe. Na dúvida, não clique — acesse o
site oficial digitando o endereço você mesmo ou pelo app oficial.

Somente biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import urlparse

# Marcas frequentemente imitadas em golpes no Brasil e seus domínios
# oficiais (lista pequena e propositalmente enxuta).
MARCAS: dict[str, set[str]] = {
    "google": {"google.com", "google.com.br"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "nubank": {"nubank.com.br"},
    "itau": {"itau.com.br"},
    "bradesco": {"bradesco.com.br"},
    "santander": {"santander.com.br"},
    "caixa": {"caixa.gov.br", "caixa.com.br"},
    "correios": {"correios.com.br"},
    "mercadolivre": {"mercadolivre.com.br", "mercadolivre.com"},
    "amazon": {"amazon.com", "amazon.com.br"},
    "apple": {"apple.com"},
    "microsoft": {"microsoft.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com", "paypal.com.br"},
}

# Encurtadores conhecidos: o destino real fica escondido atrás deles.
ENCURTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at",
    "encurtador.dev", "abre.ai", "shre.ink",
}

# TLDs (finais de domínio) muito usados em golpes por serem baratos/grátis.
# Estar num deles não prova golpe, mas soma risco junto de outros sinais.
TLDS_DE_RISCO = {
    "zip", "mov", "top", "xyz", "click", "link", "work", "loan", "men",
    "party", "review", "science", "trade", "webcam", "win", "gq", "tk",
    "ml", "cf", "ga", "buzz", "rest", "fit", "icu", "cyou", "monster",
    "online", "site", "fun", "live",
}

# Palavras-isca típicas de mensagens de golpe (sem acento, minúsculas).
PALAVRAS_ISCA = [
    "login", "premio", "urgente", "gratis", "senha", "verificar",
    "verificacao", "atualize", "atualizar", "bloqueada", "bloqueado",
    "sorteio", "bonus", "resgate", "resgatar", "confirmacao", "confirme",
    "seguranca", "atendimento", "suporte", "pix", "saque", "liberado",
    "cadastro", "validar", "recuperar",
]

# Sufixos de dois níveis comuns: o domínio registrável tem 3 partes.
SUFIXOS_COMPOSTOS = {"com.br", "gov.br", "org.br", "net.br", "co.uk", "com.ar"}

# Troca de letras por números parecidos ("g00gle", "nub4nk") — leetspeak.
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def sem_acento(texto: str) -> str:
    """Remove acentos e baixa a caixa, para comparar palavras-isca/marcas."""
    normalizado = unicodedata.normalize("NFKD", texto)
    return "".join(c for c in normalizado if not unicodedata.combining(c)).lower()


def distancia_edicao(a: str, b: str) -> int:
    """Distância de Levenshtein simples (quantas trocas separam a de b)."""
    if a == b:
        return 0
    anterior = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        atual = [i]
        for j, cb in enumerate(b, 1):
            atual.append(min(anterior[j] + 1, atual[j - 1] + 1,
                             anterior[j - 1] + (ca != cb)))
        anterior = atual
    return anterior[-1]


def dominio_registravel(host: str) -> str:
    """Aproxima o domínio 'principal': ex. login.google.com -> google.com."""
    partes = host.split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in SUFIXOS_COMPOSTOS:
        return ".".join(partes[-3:])
    if len(partes) >= 2:
        return ".".join(partes[-2:])
    return host


def _eh_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def analisar_url(url: str) -> dict:
    """Analisa uma URL como texto (sem rede) e devolve o relatório.

    Levanta ValueError com mensagem em português se a URL estiver vazia
    ou não tiver um host reconhecível.
    """
    url = (url or "").strip()
    if not url:
        raise ValueError("URL vazia: informe um link para analisar.")
    if " " in url:
        raise ValueError(f"URL inválida (contém espaços): {url!r}")

    motivos: list[dict] = []

    def sinal(nome: str, pontos: int, detalhe: str) -> None:
        motivos.append({"sinal": nome, "pontos": pontos, "detalhe": detalhe})

    # Sem esquema ("exemplo.com/login"), o urlparse trata tudo como caminho;
    # prefixamos // só para conseguir ler o host, e registramos o sinal.
    tem_esquema = "://" in url
    partes = urlparse(url if tem_esquema else "//" + url)
    host = (partes.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(
            f"URL inválida: não encontrei um domínio/host em {url!r}. "
            "Exemplo válido: https://www.exemplo.com.br/pagina")

    esquema = partes.scheme.lower() if tem_esquema else ""
    if not tem_esquema:
        sinal("sem esquema", 10,
              "o link não começa com https:// — não dá para saber se a "
              "conexão seria criptografada")
    elif esquema == "http":
        sinal("sem criptografia (http)", 15,
              "usa http:// em vez de https://: o tráfego não é criptografado")
    elif esquema != "https":
        sinal("esquema incomum", 30,
              f"esquema '{esquema}://' não é o esperado para um site (https)")

    if partes.username or "@" in partes.netloc:
        sinal("@ na URL", 30,
              "há um '@' antes do domínio: o navegador ignora o que vem "
              "antes dele, truque clássico para disfarçar o destino real")

    try:
        porta = partes.port
    except ValueError:
        porta = None
        sinal("porta inválida", 20, "a porta indicada na URL não é válida")
    if porta is not None and porta not in (80, 443):
        sinal("porta incomum", 15,
              f"porta {porta} fora do padrão (80/443) de sites comuns")

    eh_ip = _eh_ip(host)
    if eh_ip:
        sinal("IP no lugar de domínio", 25,
              f"o destino é um endereço IP ({host}), não um domínio — "
              "empresas legítimas quase nunca mandam link assim")

    rotulos = host.split(".")
    if any(r.startswith("xn--") for r in rotulos):
        sinal("punycode (xn--)", 20,
              "domínio codificado em punycode, técnica usada para imitar "
              "domínios conhecidos com letras de outros alfabetos")
    if any(ord(c) > 127 for c in host):
        sinal("caracteres de outro alfabeto no domínio", 25,
              "o domínio tem letras fora do alfabeto comum (possível "
              "homógrafo: letra parecida, mas diferente)")

    if not eh_ip and len(rotulos) >= 7:
        sinal("subdomínios em excesso", 25,
              f"{len(rotulos)} partes no domínio — golpes empilham nomes "
              "conhecidos como subdomínio para enganar o olho")
    elif not eh_ip and len(rotulos) >= 5:
        sinal("muitos subdomínios", 15,
              f"{len(rotulos)} partes no domínio; confira qual é o domínio "
              "principal (o que vem logo antes do .com/.com.br)")

    if host.count("-") >= 3:
        sinal("hífens em excesso", 10,
              "muitos hífens no domínio, padrão comum em domínios de golpe")

    registravel = dominio_registravel(host)
    tld = rotulos[-1] if rotulos else ""
    if not eh_ip and tld in TLDS_DE_RISCO:
        sinal("final de domínio de risco", 15,
              f"domínio termina em .{tld}, final barato/grátis muito "
              "usado em golpes")

    if registravel in ENCURTADORES or host in ENCURTADORES:
        sinal("link encurtado", 20,
              f"{registravel} é um encurtador: o destino real está "
              "escondido e esta análise não o revela (não acessamos o link)")

    # Imitação de marca: nome da marca (ou quase) fora do domínio oficial.
    texto_host = sem_acento(host).translate(LEET)
    rotulos_limpos = [re.sub(r"[^a-z0-9]", "", r.translate(LEET))
                      for r in sem_acento(host).split(".")]
    for marca, oficiais in MARCAS.items():
        if registravel in oficiais:
            continue  # é o domínio oficial da marca: sem sinal
        if marca in texto_host.replace("-", "").replace(".", ""):
            sinal("imitação de marca", 30,
                  f"o domínio cita '{marca}', mas o domínio principal é "
                  f"'{registravel}', que não é o oficial da marca")
            break
        # Quase igual a uma marca (1-2 letras de diferença): "goggle".
        if any(len(r) >= 4 and distancia_edicao(r, marca) in (1, 2)
               for r in rotulos_limpos):
            sinal("imitação de marca", 30,
                  f"um trecho do domínio é quase igual a '{marca}' "
                  f"(poucas letras de diferença) e '{registravel}' não é "
                  "o domínio oficial")
            break

    # Palavras-isca no domínio, caminho ou consulta.
    texto_todo = sem_acento(url)
    iscas = [p for p in PALAVRAS_ISCA
             if re.search(rf"(?<![a-z]){p}(?![a-z])", texto_todo)
             or f"-{p}" in texto_todo or f"{p}-" in texto_todo]
    if iscas:
        pontos = min(8 * len(iscas), 24)
        sinal("palavras-isca", pontos,
              "termos típicos de golpe no link: " + ", ".join(iscas[:5]))

    if len(url) > 120:
        sinal("URL muito longa", 20,
              f"{len(url)} caracteres — links enormes escondem o destino")
    elif len(url) > 75:
        sinal("URL longa", 10, f"{len(url)} caracteres")

    codificados = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if codificados >= 6:
        sinal("muitos caracteres codificados", 15,
              f"{codificados} trechos %XX escondendo o texto real do link")
    elif codificados >= 3:
        sinal("caracteres codificados", 10,
              f"{codificados} trechos %XX no link")

    pontuacao = min(100, sum(m["pontos"] for m in motivos))
    if pontuacao >= 70:
        nivel = "muito alto"
        recomendacao = ("NÃO clique e não informe dados. Se a mensagem diz "
                        "ser de uma empresa, fale com ela pelo canal oficial.")
    elif pontuacao >= 45:
        nivel = "alto"
        recomendacao = ("Evite clicar. Acesse o serviço pelo app oficial ou "
                        "digitando o endereço você mesmo.")
    elif pontuacao >= 20:
        nivel = "médio"
        recomendacao = ("Cautela: confira o domínio principal com atenção e "
                        "prefira o canal oficial antes de informar qualquer dado.")
    else:
        nivel = "baixo"
        recomendacao = ("Poucos sinais de golpe no texto do link — mas isso "
                        "NÃO garante segurança. Confira o domínio antes de "
                        "informar senha ou dados.")

    return {
        "url": url,
        "esquema": esquema or None,
        "host": host,
        "dominio_principal": registravel,
        "pontuacao": pontuacao,
        "nivel": nivel,
        "motivos": motivos,
        "recomendacao": recomendacao,
    }


def formatar_texto(resultados: list[dict]) -> str:
    linhas = []
    for r in resultados:
        if "erro" in r:
            linhas.append(f"URL: {r['url']}\n  ERRO: {r['erro']}")
            continue
        linhas.append(
            f"URL: {r['url']}\n"
            f"  Domínio principal: {r['dominio_principal']}\n"
            f"  Risco: {r['nivel'].upper()} ({r['pontuacao']}/100)")
        if r["motivos"]:
            linhas.append("  Sinais encontrados:")
            for m in r["motivos"]:
                linhas.append(f"    - [{m['sinal']} +{m['pontos']}] {m['detalhe']}")
        else:
            linhas.append("  Sinais encontrados: nenhum")
        linhas.append(f"  Recomendação: {r['recomendacao']}")
    linhas.append(
        "\nLembrete: análise offline do texto do link (nada foi acessado). "
        "É uma heurística — pontuação baixa não garante segurança.")
    return "\n".join(linhas)


def carregar_arquivo(caminho: str) -> list[str]:
    """Lê URLs de um arquivo: uma por linha, # comenta, vazias ignoradas."""
    try:
        linhas = Path(caminho).read_text(encoding="utf-8").splitlines()
    except OSError as erro:
        raise ValueError(f"Não consegui ler o arquivo '{caminho}': {erro}") from erro
    return [l.strip() for l in linhas if l.strip() and not l.strip().startswith("#")]


EXEMPLO_URLS = [
    "https://www.google.com/",
    "http://g00gle-login-premio.xyz/verificar-senha",
    "https://bit.ly/3ExemploFicticio",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="analisador-de-links-suspeitos",
        description="Analisa links suspeitos OFFLINE, só pelo texto da URL "
                    "(nunca acessa o link), e aponta sinais de phishing/golpe.",
        epilog="USO ÉTICO: ferramenta educacional e defensiva, para você "
               "avaliar links que recebeu antes de clicar. Ela não acessa, "
               "baixa nem resolve nenhum link, não coleta credenciais e não "
               "garante que um link é seguro — é uma heurística de apoio. "
               "Na dúvida, não clique: use o app/site oficial.")
    parser.add_argument("urls", nargs="*", help="uma ou mais URLs para analisar")
    parser.add_argument("--arquivo", metavar="ARQUIVO",
                        help="arquivo de texto com uma URL por linha (# comenta)")
    parser.add_argument("--formato", choices=("texto", "json"), default="texto",
                        help="formato de saída (padrão: texto)")
    parser.add_argument("--saida", metavar="ARQUIVO",
                        help="grava o relatório neste arquivo em vez de imprimir")
    parser.add_argument("--exemplo", action="store_true",
                        help="analisa URLs fictícias de demonstração")
    parser.add_argument("--falhar-se-risco", action="store_true",
                        help="sai com código 1 se algum link tiver risco alto "
                             "ou muito alto (útil em scripts)")
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.exemplo:
        urls = EXEMPLO_URLS + urls
    if args.arquivo:
        try:
            urls += carregar_arquivo(args.arquivo)
        except ValueError as erro:
            print(f"Erro: {erro}", file=sys.stderr)
            return 2
    if not urls:
        parser.print_usage(sys.stderr)
        print("Erro: informe pelo menos uma URL, --arquivo ou --exemplo.",
              file=sys.stderr)
        return 2

    resultados: list[dict] = []
    houve_erro = False
    for url in urls:
        try:
            resultados.append(analisar_url(url))
        except ValueError as erro:
            houve_erro = True
            resultados.append({"url": url, "erro": str(erro)})

    if args.formato == "json":
        relatorio = json.dumps(resultados, ensure_ascii=False, indent=2)
    else:
        relatorio = formatar_texto(resultados)

    if args.saida:
        try:
            Path(args.saida).write_text(relatorio + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro: não consegui gravar '{args.saida}': {erro}",
                  file=sys.stderr)
            return 2
        print(f"Relatório gravado em {args.saida} ({len(resultados)} link(s)).")
    else:
        print(relatorio)

    if houve_erro:
        return 2
    if args.falhar_se_risco and any(
            r.get("pontuacao", 0) >= 45 for r in resultados):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
