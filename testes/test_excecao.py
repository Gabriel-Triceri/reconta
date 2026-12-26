"""Exceção com motivo: por que não se aplica, quem decidiu e até quando vale."""

import base64
import datetime
import json
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

# isort: split
import certeza
import config
import investigacao
import relatorio_arquivo as arq
import reteste
import test_certeza  # o módulo inteiro: importar Tela repetiria os testes dela aqui
from test_certeza import TEM_TELA

if TEM_TELA:
    from test_certeza import Balao, Gtk

HOJE = datetime.date.today()
ONTEM, AMANHA = HOJE - datetime.timedelta(1), HOJE + datetime.timedelta(1)
FRASE = "O Debian já corrigiu neste pacote"


class Base(test_certeza.ComInvestigacao):
    """Descarta o OpenSSH com um motivo."""

    def descartar(self, texto=FRASE, quem="Ana", ate=AMANHA):
        a = self.achar("OpenSSH")
        self.inv.decidir(a, certeza.DESCARTOU, certeza.Motivo(texto, quem, ate))
        return a.maquina, a.titulo

    def reabrir(self):
        """Salva o relatório e começa a conferência dele."""
        with tempfile.TemporaryDirectory() as pasta:
            return reteste.comecar(reteste.ler(arq.salvar(self.inv, f"{pasta}/r.md", ".md")))


class Logica(Base):
    """O motivo na investigação, no relatório e no arquivo salvo."""

    def test_o_proprio_dia_ainda_vale(self):
        m = certeza.Motivo(ate=HOJE)
        self.assertFalse(m.vencido(HOJE))
        self.assertTrue(m.vencido(AMANHA))
        self.assertFalse(certeza.Motivo().vencido(AMANHA))

    def test_data(self):
        self.assertEqual(certeza.ler_data(" 05/01/2027 "), datetime.date(2027, 1, 5))
        for texto in ("", "31/02/2027", "2027-01-05", "05/01/27", "amanhã"):
            self.assertIsNone(certeza.ler_data(texto), texto)

    def test_guarda_sem_mudar_as_decisoes_e_desfaz(self):
        chave = self.descartar()
        self.assertEqual(self.inv.decisoes, {chave: certeza.DESCARTOU})
        self.assertEqual(self.achar("OpenSSH").motivo.texto, FRASE)
        self.inv.decidir(self.achar("OpenSSH"), "")
        self.assertEqual((self.inv.decisoes, self.inv.motivos), ({}, {}))

    def test_vencida_volta_como_achado_normal(self):
        antes = len(investigacao.achados(self.inv))
        self.descartar(ate=ONTEM)
        self.assertEqual(len(investigacao.achados(self.inv)), antes)
        a = self.achar("OpenSSH")
        self.assertEqual((a.decisao, a.motivo), ("", None))
        self.assertEqual(investigacao.descartados(self.inv), [])

    def test_relatorio_nos_tres_formatos(self):
        self.descartar()
        for formato in (".md", ".html"):
            texto = arq.montar(self.inv, formato).decode()
            for trecho in ("Motivo", "Quem decidiu", "Vale até", FRASE, "Ana", f"{AMANHA:%d/%m/%Y}"):
                self.assertIn(trecho, texto, formato)
        try:
            import cairo  # noqa: F401
        except ImportError:
            return
        self.assertTrue(arq.montar(self.inv, ".pdf").startswith(b"%PDF"))

    def test_relatorio_sem_motivo_e_com_texto_hostil(self):
        self.descartar("", "", None)
        texto = arq.montar(self.inv, ".md").decode()
        self.assertIn("| não informado | não informado | sem prazo |", texto)
        self.descartar("<script>x</script> | y\x1b[31m\u202e")
        pagina = arq.montar(self.inv, ".html").decode()
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", pagina)
        self.assertNotIn("\u202e", pagina)
        self.assertIn(r"\<script\>x\</script\> \| y", arq.montar(self.inv, ".md").decode())

    def test_reteste_traz_o_motivo_so_quando_pedem(self):
        chave = self.descartar()
        nova = self.reabrir()
        self.assertEqual((nova.decisoes, nova.motivos), ({}, {}))
        reteste.usar_decisoes(nova)
        self.assertEqual(nova.decisoes, self.inv.decisoes)
        self.assertEqual(nova.motivos[chave], certeza.Motivo(FRASE, "Ana", AMANHA))

    def test_reteste_nao_guarda_nem_aplica_vencida(self):
        chave = self.descartar(ate=ONTEM)
        nova = self.reabrir()
        self.assertEqual((nova.anterior.decisoes, nova.anterior.motivos), ({}, {}))
        nova.anterior.decisoes = {chave: certeza.DESCARTOU}  # venceu depois de salvo
        nova.anterior.motivos = {chave: certeza.Motivo(ate=ONTEM)}
        reteste.usar_decisoes(nova)
        self.assertEqual((nova.decisoes, nova.motivos), ({}, {}))

    def test_o_que_foi_marcado_agora_nao_recebe_motivo_antigo(self):
        chave = self.descartar()
        nova = self.reabrir()
        nova.decisoes[chave] = certeza.MARCOU
        reteste.usar_decisoes(nova)
        self.assertEqual((nova.decisoes[chave], nova.motivos), (certeza.MARCOU, {}))


class Adulterado(unittest.TestCase):
    """Um arquivo mexido por alguém não pode quebrar a leitura."""

    def ler(self, **extra):
        dados = {"formato": 1, "versao": 1, "pontos": [], **extra}
        dados.update(dict.fromkeys(("nome", "alvo", "autorizacao", "responsavel", "data"), "x"))
        marca = reteste.MARCA + base64.b64encode(zlib.compress(json.dumps(dados).encode()))
        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta, "r.md")
            caminho.write_bytes(marca)
            return reteste.ler(caminho)

    def test_relatorio_antigo(self):
        self.assertEqual(self.ler().motivos, {})

    def test_valor_estranho_e_ignorado(self):
        for motivos in (None, 7, "abc", {"a": 1}):
            self.assertEqual(self.ler(motivos=motivos).motivos, {}, motivos)
        ruins = [1, "abcde", [], ["m", "t"], ["m", "t", 2, "q", ""], ["m", "t", "x", "q", "31/02/2027"]]
        ruins.append({"a": 1, "b": 2, "c": 3, "d": 4, "e": 5})
        bom = ["m", "t", "a\x1b" + "b" * 500, "q" * 500, "05/01/2027"]
        ((chave, m),) = self.ler(motivos=[*ruins, bom]).motivos.items()
        self.assertEqual((chave, len(m.texto), len(m.quem)), (("m", "t"), 200, 80))
        self.assertNotIn("\x1b", m.texto)


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Formulario(Base):
    """O formulário no lugar dos botões."""

    pecas, textos = test_certeza.Tela.pecas, test_certeza.Tela.textos
    clicar = test_certeza.Tela.clicar

    def setUp(self):
        super().setUp()
        troca = mock.patch.object(config, "CFG", Path(__file__).parent / "nao-existe.json")
        troca.start()
        self.addCleanup(troca.stop)
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)
        self.b.investigacao = self.inv

    def abrir(self):
        self.inv.responsavel = "Bia"
        self.b.ver_achados()
        self.clicar("OpenSSH")
        self.clicar("Não se aplica")
        campos = self.pecas(Gtk.Entry)
        self.assertEqual(
            [c.get_accessible().get_name() for c in campos],
            ["Por quê? (opcional)", "Quem decidiu (opcional)", "Vale até (opcional)"],
        )
        return campos

    def test_marcar_e_mostrar(self):
        porque, quem, ate = self.abrir()
        self.assertEqual(self.inv.decisoes, {})
        self.assertEqual((quem.get_text(), porque.get_max_length()), ("Bia", 200))
        porque.set_text("<b>pacote</b>")
        ate.set_text(f"{AMANHA:%d/%m/%Y}")
        ate.activate()
        for trecho in ("Motivo: <b>pacote</b>", "Quem decidiu: Bia", f"Vale até: {AMANHA:%d/%m/%Y}"):
            self.assertIn(trecho, self.textos())
        self.clicar("Desfazer")
        self.assertEqual(self.inv.motivos, {})

    def test_data_ruim_avisa_e_nao_marca(self):
        *_, ate = self.abrir()
        for texto in ("31/02/2027", f"{ONTEM:%d/%m/%Y}"):
            ate.set_text(texto)
            self.clicar("Marcar")
            self.assertIn("Use uma data", self.textos())
            self.assertEqual(self.inv.decisoes, {})

    def test_cancelar(self):
        self.abrir()
        self.clicar("Cancelar")
        self.assertEqual((self.inv.decisoes, self.pecas(Gtk.Entry)), ({}, []))
        self.assertIn("Não se aplica", self.textos())

    def test_vencida_nao_conta_no_aviso_do_relatorio_antigo(self):
        chave = self.descartar()
        nova = self.reabrir()
        nova.anterior.motivos[chave].ate = ONTEM
        self.b.investigacao = nova
        with mock.patch.object(self.b, "caixa", wraps=self.b.caixa) as caixa:
            self.b.ver_investigacao()
        self.assertNotIn("Usar as marcações antigas?", [c.args[0] for c in caixa.call_args_list])


if __name__ == "__main__":
    unittest.main()
