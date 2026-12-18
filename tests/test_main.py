"""Testes do Analisador de Links Suspeitos — sem rede (análise é offline)."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import main  # noqa: E402


def sinais(resultado):
    return {m["sinal"] for m in resultado["motivos"]}


class TestAnalisarUrl(unittest.TestCase):
    def test_link_legitimo_risco_baixo(self):
        r = main.analisar_url("https://www.google.com/")
        self.assertEqual(r["nivel"], "baixo")
        self.assertEqual(r["dominio_principal"], "google.com")
        self.assertNotIn("imitação de marca", sinais(r))

    def test_dominio_oficial_com_subdominio_nao_e_imitacao(self):
        r = main.analisar_url("https://login.microsoft.com/")
        self.assertNotIn("imitação de marca", sinais(r))

    def test_imitacao_de_marca_com_leet(self):
        r = main.analisar_url("http://g00gle-login-premio.xyz/verificar")
        self.assertIn("imitação de marca", sinais(r))
        self.assertIn(r["nivel"], ("alto", "muito alto"))

    def test_marca_como_subdominio_de_outro_dominio(self):
        r = main.analisar_url("https://nubank.seguro-exemplo.com/entrar")
        self.assertIn("imitação de marca", sinais(r))
        self.assertEqual(r["dominio_principal"], "seguro-exemplo.com")

    def test_quase_marca_distancia_de_edicao(self):
        r = main.analisar_url("https://www.goggle.com/")
        self.assertIn("imitação de marca", sinais(r))

    def test_ip_no_lugar_de_dominio(self):
        r = main.analisar_url("http://192.0.2.55/login")
        self.assertIn("IP no lugar de domínio", sinais(r))

    def test_arroba_na_url(self):
        r = main.analisar_url("https://www.google.com@exemplo-malicioso.com/")
        self.assertIn("@ na URL", sinais(r))
        self.assertEqual(r["host"], "exemplo-malicioso.com")

    def test_encurtador(self):
        r = main.analisar_url("https://bit.ly/3abcDEF")
        self.assertIn("link encurtado", sinais(r))

    def test_http_sem_criptografia_e_tld_de_risco(self):
        r = main.analisar_url("http://exemplo.top/pagina")
        self.assertIn("sem criptografia (http)", sinais(r))
        self.assertIn("final de domínio de risco", sinais(r))

    def test_punycode_e_porta_incomum(self):
        r = main.analisar_url("https://xn--exmple-cua.com:8443/")
        self.assertIn("punycode (xn--)", sinais(r))
        self.assertIn("porta incomum", sinais(r))

    def test_sem_esquema(self):
        r = main.analisar_url("www.exemplo.com.br/pagina")
        self.assertIn("sem esquema", sinais(r))
        self.assertEqual(r["dominio_principal"], "exemplo.com.br")

    def test_palavras_isca_e_url_longa(self):
        url = "https://exemplo.com/" + "a" * 90 + "?urgente=premio"
        r = main.analisar_url(url)
        self.assertIn("palavras-isca", sinais(r))
        self.assertIn("URL muito longa", sinais(r))

    def test_url_vazia_erro_em_portugues(self):
        with self.assertRaises(ValueError):
            main.analisar_url("   ")

    def test_url_sem_host_erro(self):
        with self.assertRaises(ValueError):
            main.analisar_url("https:///apenas-caminho")

    def test_distancia_edicao(self):
        self.assertEqual(main.distancia_edicao("google", "google"), 0)
        self.assertEqual(main.distancia_edicao("goggle", "google"), 1)
        self.assertGreater(main.distancia_edicao("exemplo", "google"), 2)


class TestCLI(unittest.TestCase):
    def rodar(self, argv):
        saida, erros = io.StringIO(), io.StringIO()
        with redirect_stdout(saida), redirect_stderr(erros):
            codigo = main.main(argv)
        return codigo, saida.getvalue(), erros.getvalue()

    def test_exemplo_texto(self):
        codigo, saida, _ = self.rodar(["--exemplo"])
        self.assertEqual(codigo, 0)
        self.assertIn("Risco:", saida)
        self.assertIn("heurística", saida)

    def test_saida_json(self):
        codigo, saida, _ = self.rodar(
            ["https://www.google.com/", "--formato", "json"])
        self.assertEqual(codigo, 0)
        dados = json.loads(saida)
        self.assertEqual(dados[0]["nivel"], "baixo")

    def test_sem_argumentos_erro(self):
        codigo, _, erros = self.rodar([])
        self.assertEqual(codigo, 2)
        self.assertIn("informe pelo menos uma URL", erros)

    def test_arquivo_de_urls(self):
        with tempfile.TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "links.txt"
            arquivo.write_text(
                "# comentário\nhttps://www.google.com/\n\n"
                "https://bit.ly/abc\n", encoding="utf-8")
            codigo, saida, _ = self.rodar(["--arquivo", str(arquivo)])
        self.assertEqual(codigo, 0)
        self.assertIn("google.com", saida)
        self.assertIn("link encurtado", saida)

    def test_arquivo_inexistente_erro(self):
        codigo, _, erros = self.rodar(["--arquivo", "/nao/existe.txt"])
        self.assertEqual(codigo, 2)
        self.assertIn("Não consegui ler", erros)

    def test_falhar_se_risco(self):
        codigo, _, _ = self.rodar(
            ["http://g00gle-login-premio.xyz/", "--falhar-se-risco"])
        self.assertEqual(codigo, 1)


if __name__ == "__main__":
    unittest.main()
