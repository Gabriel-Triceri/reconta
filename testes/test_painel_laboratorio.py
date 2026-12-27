"""As telas do laboratório, com um espaço fechado e um jogo de mentira que seguem o contrato."""

import time
import types
import unittest
from pathlib import Path
from unittest import mock

# isort: split
from base import LAB

# isort: split
import config
from motor import explicar
from test_certeza import TEM_TELA

if TEM_TELA:
    import curiosidades
    import lab_fechado
    import laboratorio
    from investigacao import Investigacao
    from test_certeza import Balao, Gtk

ENDERECO = "192.0.2.5"
MAQUINA = {"endereco": ENDERECO, "servicos": []}
SCAN = f"""$ nmap -sV {ENDERECO}
Nmap scan report for {ENDERECO}
Host is up (0.00005s latency).
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)
80/tcp open  http    Apache httpd 2.4.62 ((Debian))"""


class Fechado:
    """Espaço fechado que não liga nada de verdade."""

    falha, tem_terminal, comando_terminal = "", True, "nsenter -t 42 -a bash"

    def __init__(self, maquina):
        self.maquina, self.ligado, self.desligado, self.terminais = maquina, False, 0, 0

    def ligar(self):
        if self.falha:
            raise lab_fechado.FalhaLab(self.falha)
        self.ligado = True

    def abrir_terminal(self):
        self.terminais += 1
        return self.tem_terminal

    def desligar(self):
        self.ligado, self.desligado = False, self.desligado + 1


class Jogo:
    """Quatro missões. O teste escolhe quantas o próximo resultado cumpre."""

    dica_depois = False
    total, aprendeu = 4, ["Achar portas abertas", "Ler os cabeçalhos de um site"]

    def __init__(self, maquina):
        self.maquina, self.endereco, self.atual = maquina, maquina["endereco"], 0
        self.cumpre, self.outro_alvo, self.conferidos, self.marcadas = 1, False, [], set()

    @property
    def terminou(self):
        return self.atual == self.total

    def missao(self):
        n = self.atual + 1
        return {
            "titulo": f"Missão de número {n}",
            "texto": f"O servidor está em {self.endereco}. Descubra.",
            "importa": f"Motivo {n}.",
            "dicas": [f"Ideia {n}", f"Opção {n}", f"Comando inteiro {n}"],
            "comando": f"nmap -p- {self.endereco}",
            "dica_depois": self.dica_depois,
        }

    def conferir(self, texto, r):
        self.conferidos.append(texto)
        feitas = []
        for _ in range(self.cumpre):
            n = self.atual + 1
            feitas.append({"numero": n, "frase": f"Você fez a {n}.", "importa": f"Motivo {n}."})
            self.atual += 1
        aviso = "" if feitas else "Falta uma porta."
        return types.SimpleNamespace(cumpridas=feitas, aviso=aviso, outro_alvo=self.outro_alvo)

    def aceitar(self, texto="", r=None):
        self.marcadas.add(self.atual)
        self.atual += 1

    def resumo(self):
        return [
            {
                "titulo": f"Missão de número {i + 1}",
                "seu": "" if i in self.marcadas else f"nmap {self.endereco}",
                "outro": f"rustscan -a {self.endereco}",
                "marcada": i in self.marcadas,
            }
            for i in range(self.total)
        ]


class Base(unittest.TestCase):
    """O balão com um espaço fechado de mentira."""

    jogo = Jogo

    def setUp(self):
        for troca in (
            mock.patch.object(config, "CFG", Path(__file__).parent / "nao-existe.json"),
            mock.patch.object(lab_fechado, "Fechado", Fechado),
            mock.patch.object(laboratorio, "Jogo", self.jogo or laboratorio.Jogo),
            mock.patch.object(curiosidades, "pesquisar", return_value=[]),
        ):
            troca.start()
            self.addCleanup(troca.stop)
        if self.jogo:
            troca = mock.patch.object(laboratorio, "sortear", lambda **_: MAQUINA)
            troca.start()
            self.addCleanup(troca.stop)
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)

    def pecas(self, tipo, w=None):
        w = w or self.b.saida
        filhos = w.get_children() if isinstance(w, Gtk.Container) else []
        return ([w] if isinstance(w, tipo) else []) + [p for f in filhos for p in self.pecas(tipo, f)]

    def textos(self):
        return "\n".join(r.get_text() for r in self.pecas(Gtk.Label))

    def botoes(self):
        return {b.get_label(): b for b in self.pecas(Gtk.Button) if b.get_label()}

    def clicar(self, nome):
        self.botoes()[nome].clicked()

    def esperar(self, condicao):
        fim = time.time() + 10
        while not condicao():
            self.assertLess(time.time(), fim, self.textos())
            Gtk.main_iteration_do(False)
            time.sleep(0.01)

    def abrir(self, fase="O servidor da escola"):
        """Escolhe um laboratório da lista."""
        self.b.ver_laboratorio()
        nome = f"Começar {fase}"
        botao = next(x for x in self.pecas(Gtk.Button) if x.get_accessible().get_name() == nome)
        botao.clicked()

    def criar(self):
        self.abrir()
        self.clicar("Criar laboratório")
        self.esperar(lambda: self.b.laboratorio)
        return self.b.laboratorio

    def conferir(self, texto=SCAN):
        self.b.conferir_laboratorio(texto, explicar(texto, LAB), ())


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Telas(Base):
    """Do convite ao fim da fase."""

    def test_antes_de_ligar(self):
        self.b.limpar()
        self.b._mais_opcoes(self.b.saida)
        self.assertEqual(next(iter(self.botoes())), "Praticar no laboratório")
        self.clicar("Praticar no laboratório")
        for fase in laboratorio.FASES:
            self.assertIn(fase["titulo"], self.textos())
        self.assertTrue(all(w.get_visible() for w in self.pecas(Gtk.Label) + self.pecas(Gtk.Button)))
        self.abrir()
        textos = self.textos()
        for trecho in ("O servidor da escola", ENDERECO, "Nada é instalado.", "só chegam a esta máquina"):
            self.assertIn(trecho, textos)
        self.assertIsNone(self.b.laboratorio)
        self.clicar("Voltar")
        self.assertIn("As portas que enganam", self.textos())
        self.clicar("Voltar")
        self.assertIn("Entenda o que o terminal respondeu", self.textos())

    def test_criar_mostra_a_missao(self):
        self.abrir()
        self.clicar("Criar laboratório")
        self.assertFalse(self.botoes()["Criando…"].get_sensitive())
        self.esperar(lambda: self.b.laboratorio)
        self.assertTrue(self.b.laboratorio.fechado.ligado)
        for trecho in ("Laboratório ligado", "Missão 1 de 4", "Missão de número 1", "clique no ícone"):
            self.assertIn(trecho, self.textos())
        self.assertFalse(self.b.trocavel)
        self.assertFalse(self.b.escrita.get_visible())
        nomes = [w.get_accessible().get_name() for w in self.pecas(Gtk.DrawingArea)]
        self.assertIn("Missão 1 de 4", nomes)

    def test_clicar_no_icone_durante_a_criacao_nao_perde_o_laboratorio(self):
        self.abrir()
        self.clicar("Criar laboratório")
        self.b.boas_vindas()
        self.assertIn("Criando…", self.botoes())
        self.esperar(lambda: self.b.laboratorio)
        self.assertIn("Missão 1 de 4", self.textos())

    def test_falha_ao_ligar(self):
        with mock.patch.object(Fechado, "falha", "O sistema não deixou criar o espaço fechado."):
            self.abrir()
            self.clicar("Criar laboratório")
            self.esperar(lambda: "não foi criado" in self.textos())
        self.assertIn("O sistema não deixou", self.textos())
        self.assertIsNone(self.b.laboratorio)
        self.assertTrue(self.botoes()["Criar laboratório"].get_sensitive())

    def test_dicas_uma_de_cada_vez(self):
        self.criar()
        self.assertNotIn("Ideia 1", self.textos())
        self.clicar("Dica")
        self.assertIn("Ideia 1", self.textos())
        self.assertNotIn("Opção 1", self.textos())
        self.clicar("Dica")
        self.assertNotIn("Copiar", self.botoes())
        self.clicar("Mostrar o comando")
        self.assertIn(f"nmap -p- {ENDERECO}", self.textos())
        self.assertIn("Copiar", self.botoes())
        self.assertNotIn("Mostrar o comando", self.botoes())
        self.b.boas_vindas()  # o que foi pedido continua na tela
        self.assertIn("Comando inteiro 1", self.textos())

    def test_terminal(self):
        lab = self.criar()
        self.clicar("Abrir terminal do laboratório")
        self.assertNotIn(Fechado.comando_terminal, self.textos())
        lab.fechado.tem_terminal = False
        self.clicar("Abrir terminal do laboratório")
        self.clicar("Abrir terminal do laboratório")
        self.assertEqual(self.textos().count(Fechado.comando_terminal), 1)
        self.assertIn("Copiar", self.botoes())

    def test_cumprida_e_explicacao_do_scan(self):
        self.b.investigacao = Investigacao("Aula", "", "", "")
        self.criar()
        self.conferir()
        textos = self.textos()
        trechos = ("Missão 1 cumprida", "Você fez a 1.", "Por que isso importa: Motivo 1.", "2 de 4")
        for trecho in trechos:
            self.assertIn(trecho, textos)
        self.clicar("Ver a explicação do scan")
        self.assertIn("22", self.textos())
        self.assertNotIn(f"Estudar só a {ENDERECO}", self.botoes())
        self.assertEqual(self.b.investigacao.itens, [])
        curiosidades.pesquisar.assert_not_called()
        self.clicar("◂ Voltar ao laboratório")
        self.assertIn("Missão 1 cumprida", self.textos())

    def test_o_mesmo_resultado_nao_e_conferido_de_novo(self):
        jogo = self.criar().jogo
        self.conferir()
        jogo.cumpre = 0
        self.conferir()
        self.assertEqual(len(jogo.conferidos), 1)
        self.assertNotIn("Ainda não", self.textos())

    def test_ainda_nao_e_acho_que_acertei(self):
        jogo = self.criar().jogo
        jogo.cumpre = 0
        self.conferir()
        for trecho in ("Ainda não", "Falta uma porta.", "Missão 1 de 4"):
            self.assertIn(trecho, self.textos())
        self.assertNotIn("Ver a explicação do scan", self.botoes())
        self.clicar("Acho que acertei")
        self.assertEqual(jogo.marcadas, {0})
        for trecho in ("Missão 1 cumprida", "Marcada por você.", "Motivo 1.", "Missão 2 de 4"):
            self.assertIn(trecho, self.textos())
        self.assertNotIn("Ainda não", self.textos())

    def test_outro_alvo(self):
        jogo = self.criar().jogo
        jogo.cumpre, jogo.outro_alvo = 0, True
        self.conferir()
        self.assertIn("Este não é o alvo", self.textos())

    def test_resultado_vai_para_a_missao_e_comando_para_a_explicacao(self):
        jogo = self.criar().jogo
        self.b.explicar_texto(f"nmap -sV {ENDERECO}")
        self.esperar(lambda: "◂ Voltar ao laboratório" in self.botoes())
        self.assertEqual(jogo.conferidos, [])
        self.b.explicar_texto(SCAN)
        self.esperar(lambda: jogo.conferidos)
        self.assertIn("Missão 1 cumprida", self.textos())

    def test_fim_apaga_antes_de_avisar(self):
        lab = self.criar()
        lab.jogo.cumpre = 3
        self.conferir()
        lab.jogo.cumpre = 0
        self.conferir(SCAN + "\n")
        ligado_ao_avisar = []
        por = self.b.por

        def espiar(w, *a):
            if isinstance(w, Gtk.Label) and "foi apagado" in w.get_text():
                ligado_ao_avisar.append(lab.fechado.ligado)
            return por(w, *a)

        with mock.patch.object(self.b, "por", espiar):
            self.clicar("Acho que acertei")
        self.assertEqual(ligado_ao_avisar, [False])
        self.assertIsNone(self.b.laboratorio)
        textos = self.textos()
        for trecho in ("Fase concluída", "Agora você sabe", "Achar portas abertas", "Outro jeito"):
            self.assertIn(trecho, textos)
        self.assertEqual(textos.count("Você usou"), 3)
        self.assertEqual(textos.count("Marcada por você\n") >= 1, True)
        self.clicar("Jogar de novo")
        self.assertIn("Criar laboratório", self.botoes())

    def test_dica_so_depois_de_tentar(self):
        with mock.patch.object(Jogo, "dica_depois", True):
            self.criar().jogo.cumpre = 0
            self.assertNotIn("Dica", self.botoes())
            self.assertIn("depois da primeira tentativa", self.textos())
            self.conferir()
            self.clicar("Dica")
            self.assertIn("Ideia 1", self.textos())
            self.b.ver_laboratorio()
            self.assertIn("Dica", self.botoes())

    def test_proximo_laboratorio(self):
        for n, fase in enumerate(laboratorio.FASES):
            self.abrir(fase["titulo"])
            self.clicar("Criar laboratório")
            self.esperar(lambda: self.b.laboratorio)
            self.b.laboratorio.jogo.cumpre = 4
            self.conferir()
            self.assertEqual("Próximo" in self.botoes(), n + 1 < len(laboratorio.FASES))
            if "Próximo" in self.botoes():
                self.clicar("Próximo")
                self.assertIn(laboratorio.FASES[n + 1]["titulo"], self.textos())

    def test_terminar_no_meio(self):
        lab = self.criar()
        self.clicar("Terminar")
        self.assertEqual(lab.fechado.desligado, 1)
        self.assertIsNone(self.b.laboratorio)
        self.assertIn("Entenda o que o terminal respondeu", self.textos())

    def test_laboratorio_que_parou(self):
        lab = self.criar()
        lab.fechado.ligado = False
        self.b.boas_vindas()
        self.assertIn("O laboratório parou", self.textos())
        self.assertIsNone(self.b.laboratorio)
        self.clicar("Criar outro")
        self.assertIn("Criar laboratório", self.botoes())


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class ComAsMissoes(Base):
    """A fase inteira com as missões de verdade: só o espaço fechado é de mentira."""

    jogo = None
    criar, conferir, pecas = Telas.criar, Telas.conferir, Telas.pecas
    textos, botoes, clicar, esperar = Telas.textos, Telas.botoes, Telas.clicar, Telas.esperar

    def test_do_comeco_ao_fim(self):
        lab = self.criar()
        m = lab.jogo.maquina
        ssh, site, escondida = (s["porta"] for s in m["servicos"])
        self.clicar("Dica")
        self.clicar("Dica")
        self.clicar("Mostrar o comando")
        comando = lab.jogo.missao()["comando"]
        self.assertEqual(self.textos().count(comando), 1)
        topo = f"Nmap scan report for {m['endereco']}\nHost is up.\nPORT STATE SERVICE\n"
        abertas = f"{ssh}/tcp open ssh\n{site}/tcp open http"
        self.conferir(f"$ {comando}\n{topo}{abertas}")
        self.assertIn("Missão 2 de 4", self.textos())
        for _ in range(3):
            lab.cumpridas, lab.aviso = [], "x"
            self.b.ver_laboratorio()
            self.clicar("Acho que acertei")
        self.assertIn("Fase concluída", self.textos())
        self.assertIn(comando, self.textos())
        self.assertEqual(lab.fechado.desligado, 1)


if __name__ == "__main__":
    unittest.main()
