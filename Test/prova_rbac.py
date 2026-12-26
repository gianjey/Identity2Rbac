# -*- coding: utf-8 -*-
"""Prove funzionali di Identity2_Rbac contro un sito in esecuzione e il suo database SQL Server.

Uso:
    python prova_rbac.py http://localhost:5992 "(localdb)\\MSSQLLocalDB" aspnet-Identity2_Rbac

L'utente amministratore e la sua password si passano con le variabili d'ambiente
RBAC_ADMIN_USER e RBAC_ADMIN_PW. Lo script crea e poi cancella i propri dati di prova
(privilegi, gruppi, utenti e articoli il cui nome inizia con "zz").
"""
import http.cookiejar
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://localhost:5992"
SERVER = sys.argv[2] if len(sys.argv) > 2 else r"(localdb)\MSSQLLocalDB"
DATABASE = sys.argv[3] if len(sys.argv) > 3 else "aspnet-Identity2_Rbac"
ADMIN_USER = os.environ.get("RBAC_ADMIN_USER", "")
ADMIN_PW = os.environ.get("RBAC_ADMIN_PW", "")
PW_PROVA = "Zz-Prova-" + "12345"

esiti = []


def verifica(nome, condizione, dettaglio=""):
    esiti.append((nome, bool(condizione)))
    print("%-4s %s%s" % ("ok" if condizione else "NO", nome,
                         "" if condizione or not dettaglio else "   [" + str(dettaglio)[:300] + "]"))


def sql(query):
    """Esegue una query e restituisce le righe come liste di stringhe."""
    out = subprocess.run(
        ["sqlcmd", "-S", SERVER, "-E", "-d", DATABASE, "-W", "-h", "-1", "-s", "|",
         "-Q", "SET NOCOUNT ON; " + query],
        capture_output=True, text=True).stdout
    return [r.split("|") for r in out.splitlines() if r.strip()]


def scalare(query):
    righe = sql(query)
    return righe[0][0] if righe else None


class Sessione:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def _apri(self, req):
        try:
            r = self.opener.open(req, timeout=120)
            return r.getcode(), r.read().decode("utf-8", "replace"), r.geturl()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), e.geturl()

    def get(self, percorso):
        return self._apri(urllib.request.Request(BASE + percorso))

    def token(self, percorso):
        _, corpo, _ = self.get(percorso)
        m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', corpo)
        return m.group(1) if m else None

    def post(self, percorso, dati, modulo=None, con_token=True):
        """Invia un form. 'modulo' e' la pagina da cui leggere il token anti-CSRF."""
        dati = list(dati.items()) if isinstance(dati, dict) else list(dati)
        if con_token:
            t = self.token(modulo or percorso)
            if t:
                dati.append(("__RequestVerificationToken", t))
        corpo = urllib.parse.urlencode(dati, doseq=True).encode()
        return self._apri(urllib.request.Request(BASE + percorso, data=corpo))

    def login(self, utente, password):
        return self.post("/Account/Login", {"Email": utente, "Password": password, "RememberMe": "false"})

    def autenticato(self):
        _, corpo, _ = self.get("/")
        return "Log off" in corpo


def id_ruolo(nome):
    return scalare("SELECT Id FROM AspNetRoles WHERE Name='%s'" % nome)


def id_gruppo(nome):
    return scalare("SELECT Id FROM ApplicationGroups WHERE Name='%s'" % nome)


def id_utente(email):
    return scalare("SELECT Id FROM AspNetUsers WHERE Email='%s'" % email)


def ruoli_utente(email):
    return sorted(r[0] for r in sql(
        "SELECT r.Name FROM AspNetUserRoles ur JOIN AspNetRoles r ON r.Id=ur.RoleId "
        "JOIN AspNetUsers u ON u.Id=ur.UserId WHERE u.Email='%s'" % email))


def ruoli_gruppo(nome):
    return sorted(r[0] for r in sql(
        "SELECT r.Name FROM ApplicationGroupRoles gr JOIN AspNetRoles r ON r.Id=gr.ApplicationRoleId "
        "JOIN ApplicationGroups g ON g.Id=gr.ApplicationGroupId WHERE g.Name='%s'" % nome))


def orfani():
    return (int(scalare("SELECT COUNT(*) FROM ApplicationGroupRoles gr WHERE NOT EXISTS "
                        "(SELECT 1 FROM AspNetRoles r WHERE r.Id=gr.ApplicationRoleId)")),
            int(scalare("SELECT COUNT(*) FROM ApplicationUserGroups ug WHERE NOT EXISTS "
                        "(SELECT 1 FROM AspNetUsers u WHERE u.Id=ug.ApplicationUserId)")))


def pulizia():
    sql("DELETE FROM Articolo WHERE Titolo LIKE 'zz%';"
        "DELETE FROM ApplicationUserGroups WHERE ApplicationUserId IN (SELECT Id FROM AspNetUsers WHERE Email LIKE 'zz%');"
        "DELETE FROM AspNetUsers WHERE Email LIKE 'zz%';"
        "DELETE FROM ApplicationGroups WHERE Name LIKE 'zz%' OR Name IS NULL OR Name='';"
        "DELETE FROM ApplicationGroupRoles WHERE ApplicationRoleId IN (SELECT Id FROM AspNetRoles WHERE Name LIKE 'zz%');"
        "DELETE FROM AspNetRoles WHERE Name LIKE 'zz%';")


def main():
    if not ADMIN_USER or not ADMIN_PW:
        sys.exit("Impostare RBAC_ADMIN_USER e RBAC_ADMIN_PW")
    # Su un database nuovo e' il primo accesso a crearlo (tabelle, amministratore, dati di esempio)
    Sessione().login(ADMIN_USER, ADMIN_PW)
    pulizia()
    orfani_iniziali = orfani()

    # ---------------------------------------------------------------- anonimo
    anonimo = Sessione()
    stato, corpo, _ = anonimo.get("/")
    verifica("home visibile senza accesso", stato == 200 and "Log in" in corpo, stato)
    for pagina in ("/Articolo", "/UsersAdmin", "/GroupsAdmin", "/RolesAdmin", "/Home/About", "/Manage"):
        stato, _, url = anonimo.get(pagina)
        verifica("anonimo su %s rimandato al login" % pagina, "/Account/Login" in url, (stato, url))
    stato, _, _ = anonimo.login(ADMIN_USER, "password-sbagliata-1A!")
    verifica("password sbagliata: accesso negato", not anonimo.autenticato(), stato)

    # ---------------------------------------------------------- amministratore
    admin = Sessione()
    admin.login(ADMIN_USER, ADMIN_PW)
    _, corpo, _ = admin.get("/")
    verifica("accesso amministratore", "Log off" in corpo)
    verifica("menu di amministrazione visibile", all(v in corpo for v in ("RolesAdmin", "UsersAdmin", "GroupsAdmin")))
    for pagina in ("/RolesAdmin", "/UsersAdmin", "/GroupsAdmin", "/Articolo",
                   "/RolesAdmin?sortOrder=name_desc&searchString=Art", "/UsersAdmin?sortOrder=surname&page=1",
                   "/GroupsAdmin?sortOrder=description_desc&searchString=User", "/Articolo?sortOrder=titolo_desc",
                   "/RolesAdmin?page=2", "/UsersAdmin?page=99", "/Manage"):
        stato, _, _ = admin.get(pagina)
        verifica("amministratore apre %s" % pagina, stato == 200, stato)

    # ------------------------------------------------------------- privilegi
    for nome in ("zzPriv_A", "zzPriv_B", "zzPriv_C"):
        stato, _, url = admin.post("/RolesAdmin/Create", {"Name": nome})
        verifica("creazione privilegio %s" % nome, id_ruolo(nome) is not None, (stato, url))
    stato, corpo, _ = admin.post("/RolesAdmin/Create", {"Name": "zzPriv_A"})
    verifica("privilegio doppio: errore mostrato nel form", stato == 200 and "zzPriv_A" in corpo and
             int(scalare("SELECT COUNT(*) FROM AspNetRoles WHERE Name='zzPriv_A'")) == 1, stato)
    stato, _, _ = admin.post("/RolesAdmin/Create", {"Name": ""})
    verifica("privilegio senza nome rifiutato", stato == 200 and
             int(scalare("SELECT COUNT(*) FROM AspNetRoles WHERE Name IS NULL OR Name=''")) == 0, stato)
    stato, _, _ = admin.post("/RolesAdmin/Create", {"Name": "zzPriv_CSRF"}, con_token=False)
    verifica("creazione privilegio senza token anti-CSRF rifiutata", id_ruolo("zzPriv_CSRF") is None, stato)
    stato, _, _ = admin.get("/RolesAdmin/Details/999999")
    verifica("dettaglio di un privilegio inesistente: 404", stato == 404, stato)
    stato, _, _ = admin.get("/RolesAdmin/Edit/999999")
    verifica("modifica di un privilegio inesistente: 404", stato == 404, stato)
    stato, _, _ = admin.post("/RolesAdmin/Edit/999999", {"Id": "999999", "Name": "zzX"},
                             modulo="/RolesAdmin/Edit/" + id_ruolo("zzPriv_C"))
    verifica("salvataggio di un privilegio inesistente: 404", stato == 404, stato)
    idc = id_ruolo("zzPriv_C")
    stato, corpo, _ = admin.post("/RolesAdmin/Edit/" + idc, {"Id": idc, "Name": "zzPriv_A"})
    verifica("rinomina su un nome gia' usato: errore mostrato", stato == 200 and "/RolesAdmin/Edit" in corpo and
             scalare("SELECT Name FROM AspNetRoles WHERE Id=" + idc) == "zzPriv_C", stato)
    stato, _, _ = admin.post("/RolesAdmin/Edit/" + idc, {"Id": idc, "Name": "zzPriv_C2"})
    verifica("rinomina privilegio", scalare("SELECT Name FROM AspNetRoles WHERE Id=" + idc) == "zzPriv_C2", stato)
    stato, _, _ = admin.get("/RolesAdmin/Details/" + idc)
    verifica("dettaglio privilegio", stato == 200, stato)

    # ----------------------------------------------------------------- gruppi
    stato, _, _ = admin.post("/GroupsAdmin/Create", [("Name", "zzGruppo1"), ("Description", "prova 1"),
                                                     ("selectedRoles", "zzPriv_A"), ("selectedRoles", "Articolo_Read"),
                                                     ("selectedRoles", "Articolo_Create")])
    verifica("creazione gruppo con privilegi", ruoli_gruppo("zzGruppo1") == ["Articolo_Create", "Articolo_Read", "zzPriv_A"],
             (stato, ruoli_gruppo("zzGruppo1")))
    stato, _, _ = admin.post("/GroupsAdmin/Create", [("Name", "zzGruppo2"), ("Description", "prova 2"),
                                                     ("selectedRoles", "zzPriv_B"), ("selectedRoles", "Articolo_Read")])
    verifica("creazione secondo gruppo", ruoli_gruppo("zzGruppo2") == ["Articolo_Read", "zzPriv_B"], stato)
    prima = int(scalare("SELECT COUNT(*) FROM ApplicationGroups"))
    stato, _, _ = admin.post("/GroupsAdmin/Create", [("Name", ""), ("Description", "senza nome")])
    verifica("gruppo senza nome rifiutato (form riproposto)", stato == 200 and
             int(scalare("SELECT COUNT(*) FROM ApplicationGroups")) == prima, stato)
    stato, _, _ = admin.post("/GroupsAdmin/Create", [("Name", "zzGruppo1"), ("Description", "doppione")])
    verifica("gruppo con nome gia' usato rifiutato", stato == 200 and
             int(scalare("SELECT COUNT(*) FROM ApplicationGroups WHERE Name='zzGruppo1'")) == 1, stato)
    g1, g2 = id_gruppo("zzGruppo1"), id_gruppo("zzGruppo2")
    for pagina in ("/GroupsAdmin/Details/" + g1, "/GroupsAdmin/Edit/" + g1, "/GroupsAdmin/Delete/" + g1):
        stato, _, _ = admin.get(pagina)
        verifica("amministratore apre %s" % pagina.rsplit("/", 1)[0], stato == 200, stato)
    for pagina in ("/GroupsAdmin/Details/999999", "/GroupsAdmin/Edit/999999", "/GroupsAdmin/Delete/999999"):
        stato, _, _ = admin.get(pagina)
        verifica("%s di un gruppo inesistente: 404" % pagina.split("/")[2], stato == 404, stato)
    stato, _, _ = admin.post("/GroupsAdmin/Delete/999999", {}, modulo="/GroupsAdmin/Delete/" + g1)
    verifica("cancellazione di un gruppo inesistente: 404", stato == 404, stato)
    stato, _, _ = admin.post("/GroupsAdmin/Edit/" + g1, [("Id", g1), ("Name", ""), ("Description", "x")])
    verifica("modifica gruppo senza nome: form riproposto", stato == 200 and
             scalare("SELECT Name FROM ApplicationGroups WHERE Id=" + g1) == "zzGruppo1", stato)

    # ----------------------------------------------------------------- utenti
    def crea_utente(email, gruppi, password=PW_PROVA, con_token=True):
        dati = [("Email", email), ("Name", "Nome"), ("SurName", "Cognome"),
                ("Password", password), ("ConfirmPassword", password)]
        dati += [("selectedGroups", g) for g in gruppi]
        return admin.post("/UsersAdmin/Create", dati, con_token=con_token)

    stato, _, _ = crea_utente("zz1@prova.test", [g1])
    verifica("creazione utente nel gruppo 1", id_utente("zz1@prova.test") is not None, stato)
    verifica("l'utente riceve i privilegi del gruppo",
             ruoli_utente("zz1@prova.test") == ["Articolo_Create", "Articolo_Read", "zzPriv_A"], ruoli_utente("zz1@prova.test"))
    stato, _, _ = crea_utente("zz2@prova.test", [g1, g2])
    verifica("utente in due gruppi: unione dei privilegi",
             ruoli_utente("zz2@prova.test") == ["Articolo_Create", "Articolo_Read", "zzPriv_A", "zzPriv_B"],
             (stato, ruoli_utente("zz2@prova.test")))
    stato, _, _ = crea_utente("zz3@prova.test", [])
    verifica("utente senza gruppi: nessun privilegio",
             id_utente("zz3@prova.test") is not None and ruoli_utente("zz3@prova.test") == [], stato)
    stato, corpo, _ = crea_utente("zz4@prova.test", [g1], password="debole")
    verifica("password debole: form riproposto con l'errore", stato == 200 and id_utente("zz4@prova.test") is None
             and "validation-summary-errors" in corpo, stato)
    stato, corpo, _ = crea_utente("zz1@prova.test", [g1])
    verifica("email gia' usata: form riproposto con l'errore", stato == 200 and "validation-summary-errors" in corpo and
             int(scalare("SELECT COUNT(*) FROM AspNetUsers WHERE Email='zz1@prova.test'")) == 1, stato)
    stato, _, _ = crea_utente("zzcsrf@prova.test", [g1], con_token=False)
    verifica("creazione utente senza token anti-CSRF rifiutata", id_utente("zzcsrf@prova.test") is None, stato)
    u1, u2, u3 = id_utente("zz1@prova.test"), id_utente("zz2@prova.test"), id_utente("zz3@prova.test")
    for pagina in ("/UsersAdmin/Details/" + u1, "/UsersAdmin/Edit/" + u1, "/UsersAdmin/Delete/" + u1):
        stato, _, _ = admin.get(pagina)
        verifica("amministratore apre %s" % pagina.rsplit("/", 1)[0], stato == 200, stato)
    for pagina in ("/UsersAdmin/Details/999999", "/UsersAdmin/Edit/999999", "/UsersAdmin/Delete/999999"):
        stato, _, _ = admin.get(pagina)
        verifica("%s di un utente inesistente: 404" % pagina.split("/")[2], stato == 404, stato)
    stato, corpo, _ = admin.post("/UsersAdmin/Edit/" + u3, [("Id", u3), ("Email", "non-una-email"), ("Name", "N"), ("SurName", "C")])
    verifica("modifica utente con email non valida: form riproposto", stato == 200 and
             scalare("SELECT Email FROM AspNetUsers WHERE Id=" + u3) == "zz3@prova.test", stato)
    stato, corpo, _ = admin.post("/UsersAdmin/Edit/" + u3, [("Id", u3), ("Email", "zz1@prova.test"), ("Name", "N"), ("SurName", "C")])
    verifica("modifica utente con email di un altro: errore mostrato", stato == 200 and "/UsersAdmin/Edit" in corpo and
             scalare("SELECT Email FROM AspNetUsers WHERE Id=" + u3) == "zz3@prova.test", stato)
    stato, _, _ = admin.post("/UsersAdmin/Edit/" + u3, [("Id", u3), ("Email", "zz3@prova.test"), ("Name", "Nuovo"),
                                                        ("SurName", "Nome"), ("selectedGroups", g2)])
    verifica("modifica utente: dati e gruppi salvati", scalare("SELECT Name FROM AspNetUsers WHERE Id=" + u3) == "Nuovo"
             and ruoli_utente("zz3@prova.test") == ["Articolo_Read", "zzPriv_B"], (stato, ruoli_utente("zz3@prova.test")))

    # ------------------------------------------- controllo degli accessi (403)
    utente1 = Sessione()
    utente1.login("zz1@prova.test", PW_PROVA)
    _, corpo, _ = utente1.get("/")
    verifica("accesso dell'utente 1", "Log off" in corpo)
    verifica("utente 1: menu Articolo si', menu di amministrazione no", "/Articolo" in corpo and "UsersAdmin" not in corpo)
    if scalare("SELECT COUNT(*) FROM Articolo") == "0":
        sql("INSERT INTO Articolo (Titolo, Testo) VALUES ('zzBase', 'articolo di prova')")
    art = scalare("SELECT MIN(id) FROM Articolo")
    attesi = [("/Articolo", 200), ("/Articolo/Details/" + art, 200), ("/Articolo/Create", 200),
              ("/Articolo/Edit/" + art, 403), ("/Articolo/Delete/" + art, 403),
              ("/UsersAdmin", 403), ("/GroupsAdmin", 403), ("/RolesAdmin", 403), ("/UsersAdmin/Edit/" + u1, 403),
              ("/Home/About", 200)]
    for pagina, atteso in attesi:
        stato, _, _ = utente1.get(pagina)
        verifica("utente 1 su %s: %d" % (pagina, atteso), stato == atteso, stato)
    stato, _, _ = utente1.post("/Articolo/Create", {"Titolo": "zzArticolo", "Testo": "testo di prova"})
    verifica("utente 1 crea un articolo", scalare("SELECT COUNT(*) FROM Articolo WHERE Titolo='zzArticolo'") == "1", stato)
    zz = scalare("SELECT id FROM Articolo WHERE Titolo='zzArticolo'")
    quanti = scalare("SELECT COUNT(*) FROM Articolo")
    for titolo, testo, caso in (("", "testo", "senza titolo"), ("zzTitolo", "", "senza testo"),
                                ("zz" + "t" * 60, "testo", "con titolo troppo lungo"), ("zzTitolo", "t" * 300, "con testo troppo lungo")):
        stato, corpo, _ = utente1.post("/Articolo/Create", {"Titolo": titolo, "Testo": testo})
        verifica("articolo %s: form riproposto con l'errore" % caso, stato == 200 and "field-validation-error" in corpo
                 and scalare("SELECT COUNT(*) FROM Articolo") == quanti, stato)
    stato, _, _ = utente1.post("/Articolo/Delete/" + zz, {}, modulo="/Articolo/Create")
    verifica("utente 1 non puo' cancellare l'articolo (403)", stato == 403 and
             scalare("SELECT COUNT(*) FROM Articolo WHERE id=" + zz) == "1", stato)
    stato, _, _ = utente1.post("/Articolo/Edit/" + zz, {"id": zz, "Titolo": "zzModificato", "Testo": "x"}, modulo="/Articolo/Create")
    verifica("utente 1 non puo' modificare l'articolo (403)", stato == 403 and
             scalare("SELECT Titolo FROM Articolo WHERE id=" + zz) == "zzArticolo", stato)
    stato, _, _ = utente1.post("/RolesAdmin/Create", {"Name": "zzPriv_Abuso"}, modulo="/Articolo/Create")
    verifica("utente 1 non puo' creare privilegi (403)", stato == 403 and id_ruolo("zzPriv_Abuso") is None, stato)

    senza = Sessione()
    senza.login("zz3@prova.test", PW_PROVA)
    sql("SELECT 1")
    # l'utente 3 ha solo Articolo_Read e zzPriv_B
    for pagina, atteso in (("/Articolo", 200), ("/Articolo/Create", 403), ("/UsersAdmin", 403)):
        stato, _, _ = senza.get(pagina)
        verifica("utente 3 su %s: %d" % (pagina, atteso), stato == atteso, stato)
    stato, _, _ = admin.get("/Articolo/Create")
    verifica("l'amministratore legge gli articoli ma non li crea (403)", stato == 403, stato)

    # ------------------------------------- cambio dei privilegi di un gruppo
    stato, _, _ = admin.post("/GroupsAdmin/Edit/" + g1, [("Id", g1), ("Name", "zzGruppo1"), ("Description", "modificato"),
                                                         ("selectedRoles", "Articolo_Read"), ("selectedRoles", "Articolo_Edit"),
                                                         ("selectedRoles", "Articolo_Delete")])
    verifica("modifica dei privilegi del gruppo 1",
             ruoli_gruppo("zzGruppo1") == ["Articolo_Delete", "Articolo_Edit", "Articolo_Read"], (stato, ruoli_gruppo("zzGruppo1")))
    verifica("i privilegi dell'utente 1 seguono il gruppo",
             ruoli_utente("zz1@prova.test") == ["Articolo_Delete", "Articolo_Edit", "Articolo_Read"], ruoli_utente("zz1@prova.test"))
    verifica("utente 2: privilegi del gruppo 1 nuovi piu' quelli del gruppo 2",
             ruoli_utente("zz2@prova.test") == ["Articolo_Delete", "Articolo_Edit", "Articolo_Read", "zzPriv_B"],
             ruoli_utente("zz2@prova.test"))
    stato, _, _ = utente1.get("/Articolo/Create")
    verifica("privilegio tolto: la sessione gia' aperta lo perde subito (403)", stato == 403, stato)
    stato, _, _ = utente1.get("/Articolo/Edit/" + zz)
    verifica("privilegio aggiunto: la sessione gia' aperta lo ottiene subito", stato == 200, stato)
    stato, _, _ = utente1.post("/Articolo/Edit/" + zz, {"id": zz, "Titolo": "zzModificato", "Testo": "y"})
    verifica("utente 1 ora modifica l'articolo", scalare("SELECT Titolo FROM Articolo WHERE id=" + zz) == "zzModificato", stato)
    stato, _, _ = utente1.post("/Articolo/Edit/999999", {"id": "999999", "Titolo": "zzFantasma", "Testo": "y"},
                               modulo="/Articolo/Edit/" + zz)
    verifica("modifica di un articolo inesistente: 404", stato == 404, stato)
    stato, _, _ = utente1.post("/Articolo/Delete/999999", {}, modulo="/Articolo/Delete/" + zz)
    verifica("cancellazione di un articolo inesistente: 404", stato == 404, stato)
    stato, _, _ = utente1.post("/Articolo/Delete/" + zz, {})
    verifica("utente 1 ora cancella l'articolo", scalare("SELECT COUNT(*) FROM Articolo WHERE id=" + zz) == "0", stato)

    # --------------------------------------------- cambio dei gruppi dell'utente
    stato, _, _ = admin.post("/UsersAdmin/Edit/" + u2, [("Id", u2), ("Email", "zz2@prova.test"), ("Name", "Nome"),
                                                        ("SurName", "Cognome"), ("selectedGroups", g2)])
    verifica("utente 2 tolto dal gruppo 1: restano i privilegi del gruppo 2",
             ruoli_utente("zz2@prova.test") == ["Articolo_Read", "zzPriv_B"], (stato, ruoli_utente("zz2@prova.test")))
    stato, _, _ = admin.post("/UsersAdmin/Edit/" + u2, [("Id", u2), ("Email", "zz2@prova.test"), ("Name", "Nome"),
                                                        ("SurName", "Cognome")])
    verifica("utente 2 tolto da tutti i gruppi: nessun privilegio", ruoli_utente("zz2@prova.test") == [], stato)
    admin.post("/UsersAdmin/Edit/" + u2, [("Id", u2), ("Email", "zz2@prova.test"), ("Name", "Nome"),
                                          ("SurName", "Cognome"), ("selectedGroups", g1), ("selectedGroups", g2)])

    # --------------------------------------------------------- cancellazioni
    idb = id_ruolo("zzPriv_B")
    stato, _, _ = admin.post("/RolesAdmin/Delete/" + idb, {})
    verifica("cancellazione di un privilegio in uso", id_ruolo("zzPriv_B") is None, stato)
    verifica("il privilegio cancellato sparisce da gruppi e utenti, senza righe orfane",
             orfani() == orfani_iniziali and "zzPriv_B" not in ruoli_utente("zz2@prova.test")
             and ruoli_gruppo("zzGruppo2") == ["Articolo_Read"], (orfani(), ruoli_gruppo("zzGruppo2")))
    stato, _, _ = admin.get("/GroupsAdmin/Edit/" + g2)
    verifica("il gruppo resta modificabile dopo la cancellazione del privilegio", stato == 200, stato)
    stato, _, _ = admin.post("/RolesAdmin/Delete/999999", {}, modulo="/RolesAdmin/Delete/" + id_ruolo("zzPriv_A"))
    verifica("cancellazione di un privilegio inesistente: 404", stato == 404, stato)

    stato, _, _ = admin.post("/GroupsAdmin/Delete/" + g1, {})
    verifica("cancellazione del gruppo 1", id_gruppo("zzGruppo1") is None, stato)
    verifica("gli utenti del gruppo cancellato perdono i suoi privilegi",
             ruoli_utente("zz1@prova.test") == [] and ruoli_utente("zz2@prova.test") == ["Articolo_Read"],
             (ruoli_utente("zz1@prova.test"), ruoli_utente("zz2@prova.test")))
    stato, _, _ = utente1.get("/Articolo")
    verifica("utente 1 rimasto senza privilegi: 403 sugli articoli", stato == 403, stato)

    stato, _, _ = admin.post("/UsersAdmin/Delete/" + u2, {})
    verifica("cancellazione dell'utente 2", id_utente("zz2@prova.test") is None, stato)
    verifica("nessuna riga orfana dopo la cancellazione dell'utente",
             orfani() == orfani_iniziali and scalare("SELECT COUNT(*) FROM ApplicationUserGroups WHERE ApplicationUserId=" + u2) == "0"
             and scalare("SELECT COUNT(*) FROM AspNetUserRoles WHERE UserId=" + u2) == "0", orfani())
    stato, _, _ = admin.post("/UsersAdmin/Delete/999999", {}, modulo="/UsersAdmin/Delete/" + u1)
    verifica("cancellazione di un utente inesistente: 404", stato == 404, stato)
    senza2 = Sessione()
    senza2.login("zz2@prova.test", PW_PROVA)
    verifica("l'utente cancellato non accede piu'", not senza2.autenticato())

    # ------------------------------------- registrazione, password dimenticata, cambio password
    import html
    nuovo = Sessione()
    stato, corpo, _ = nuovo.post("/Account/Register", {"Email": "zzreg@prova.test", "Name": "Reg", "SurName": "Istrato",
                                                       "Password": PW_PROVA, "ConfirmPassword": PW_PROVA})
    m = re.search(r'href="([^"]*ConfirmEmail[^"]*)"', corpo)
    verifica("registrazione: utente creato, email non confermata, link mostrato in locale",
             m is not None and scalare("SELECT EmailConfirmed FROM AspNetUsers WHERE Email='zzreg@prova.test'") == "0", stato)
    verifica("l'utente registrato non ha privilegi", ruoli_utente("zzreg@prova.test") == [])
    if m:
        stato, _, _ = nuovo.get(html.unescape(m.group(1)).replace(BASE, ""))
        verifica("conferma dell'email", scalare("SELECT EmailConfirmed FROM AspNetUsers WHERE Email='zzreg@prova.test'") == "1", stato)
    stato, corpo, _ = nuovo.post("/Account/Register", {"Email": "zzreg@prova.test", "Name": "Reg", "SurName": "Istrato",
                                                       "Password": PW_PROVA, "ConfirmPassword": PW_PROVA})
    verifica("registrazione con email gia' usata rifiutata", stato == 200 and "validation-summary-errors" in corpo and
             scalare("SELECT COUNT(*) FROM AspNetUsers WHERE Email='zzreg@prova.test'") == "1", stato)
    stato, corpo, _ = nuovo.post("/Account/ForgotPassword", {"Email": "zzinesistente@prova.test"})
    verifica("password dimenticata per un utente inesistente: nessun link", stato == 200 and "ResetPassword" not in corpo, stato)
    stato, corpo, _ = nuovo.post("/Account/ForgotPassword", {"Email": "zzreg@prova.test"})
    m = re.search(r'href="([^"]*ResetPassword[^"]*)"', corpo)
    verifica("password dimenticata: link mostrato in locale", m is not None, stato)
    pw_nuova = PW_PROVA + "-b"
    if m:
        collegamento = html.unescape(m.group(1)).replace(BASE, "")
        codice = urllib.parse.parse_qs(urllib.parse.urlparse(collegamento).query)["code"][0]
        stato, corpo, _ = nuovo.post("/Account/ResetPassword", {"Email": "zzreg@prova.test", "Password": pw_nuova,
                                                                "ConfirmPassword": pw_nuova, "Code": "codice-falso"}, modulo=collegamento)
        verifica("cambio password con codice falso rifiutato", "validation-summary-errors" in corpo, stato)
        stato, _, url = nuovo.post("/Account/ResetPassword", {"Email": "zzreg@prova.test", "Password": pw_nuova,
                                                              "ConfirmPassword": pw_nuova, "Code": codice}, modulo=collegamento)
        verifica("cambio password con il codice giusto", "ResetPasswordConfirmation" in url, (stato, url))
    vecchia = Sessione(); vecchia.login("zzreg@prova.test", PW_PROVA)
    verifica("la vecchia password non vale piu'", not vecchia.autenticato())
    a1 = Sessione(); a1.login("zzreg@prova.test", pw_nuova)
    a2 = Sessione(); a2.login("zzreg@prova.test", pw_nuova)
    verifica("accesso con la nuova password (due sessioni)", a1.autenticato() and a2.autenticato())
    pw_terza = PW_PROVA + "-c"
    stato, _, url = a1.post("/Manage/ChangePassword", {"OldPassword": pw_nuova, "NewPassword": pw_terza, "ConfirmPassword": pw_terza})
    verifica("cambio password dal profilo", "ChangePasswordSuccess" in url, (stato, url))
    verifica("chi ha cambiato la password resta collegato", a1.autenticato())
    verifica("l'altra sessione dello stesso utente viene chiusa", not a2.autenticato())

    # ------------------------------------------------- blocco dopo cinque password sbagliate
    for _ in range(5):
        Sessione().login("zzreg@prova.test", "sbagliata-1A!")
    bloccato = Sessione()
    stato, corpo, _ = bloccato.login("zzreg@prova.test", pw_terza)
    verifica("dopo 5 password sbagliate l'utente e' bloccato anche con quella giusta",
             not bloccato.autenticato() and "Locked out" in corpo, stato)
    sql("UPDATE AspNetUsers SET LockoutEndDateUtc=NULL, AccessFailedCount=0 WHERE Email='zzreg@prova.test'")
    verifica("finito il blocco l'utente rientra", bloccato.login("zzreg@prova.test", pw_terza) and bloccato.autenticato())
    for _ in range(6):
        Sessione().login(ADMIN_USER, "sbagliata-1A!")
    verifica("l'amministratore iniziale (blocco disattivato) non viene bloccato", admin.get("/UsersAdmin")[0] == 200
             and Sessione().login(ADMIN_USER, ADMIN_PW) and scalare("SELECT LockoutEnabled FROM AspNetUsers WHERE Email='%s'" % ADMIN_USER) == "0")

    # ------------------------------------------------- protezione dell'ultimo amministratore
    ida = id_ruolo("Admin")
    stato, _, _ = admin.post("/RolesAdmin/Delete/" + ida, {})
    verifica("il privilegio Admin non si puo' cancellare", id_ruolo("Admin") is not None, stato)
    stato, _, _ = admin.post("/RolesAdmin/Edit/" + ida, {"Id": ida, "Name": "zzAdminRinominato"})
    verifica("il privilegio Admin non si puo' rinominare", id_ruolo("Admin") is not None, stato)
    me = id_utente(ADMIN_USER)
    stato, _, _ = admin.post("/UsersAdmin/Delete/" + me, {})
    verifica("l'amministratore non puo' cancellare se stesso", id_utente(ADMIN_USER) is not None, stato)
    stato, _, _ = admin.get("/UsersAdmin")
    verifica("l'amministratore lavora ancora dopo i tentativi", stato == 200, stato)

    # ------------------------------------------------------------------ uscita
    stato, _, _ = admin.post("/Account/LogOff", {}, modulo="/")
    verifica("uscita dell'amministratore", not admin.autenticato(), stato)

    pulizia()
    verifica("dati di prova rimossi, nessuna riga orfana", orfani() == orfani_iniziali, orfani())

    falliti = [n for n, ok in esiti if not ok]
    print("\n%d prove, %d fallite" % (len(esiti), len(falliti)))
    for n in falliti:
        print("  NO  " + n)
    sys.exit(1 if falliti else 0)


if __name__ == "__main__":
    main()
