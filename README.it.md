# Identity2Rbac

[English](README.md) | **Italiano**

Base per applicazioni ASP.NET MVC 5 con accesso basato sui ruoli (RBAC): utenti, ruoli e privilegi gestiti con ASP.NET Identity 2 su SQL Server.

Il repository contiene una soluzione Visual Studio con un solo progetto web: le pagine di accesso e registrazione, le pagine di amministrazione di privilegi, gruppi e utenti, e una tabella di esempio (`Articolo`) le cui pagine sono protette dai privilegi. Contiene anche uno script che prova il sito in esecuzione.

Un utente appartiene a uno o più **ruoli** (qui chiamati *gruppi*); ogni ruolo raccoglie dei **privilegi**; ogni azione di un controller dichiara quale privilegio serve per eseguirla.

![Modifica di un gruppo: si scelgono i privilegi che il gruppo concede](Doc/img/gruppo-modifica.png)

## Le versioni di questo progetto

La stessa applicazione esiste in cinque repository. Questo è il primo; gli altri sono riscritture su .NET 10.

| Repository | Server | Interfaccia |
| --- | --- | --- |
| **Identity2Rbac** (questo) | ASP.NET MVC 5, .NET Framework 4.8 | Viste Razor, Bootstrap 3 |
| [IdentityRbacCore](https://github.com/gianjey/IdentityRbacCore) | ASP.NET Core MVC, .NET 10 | Viste Razor, Bootstrap 5 |
| [IdentityRbacAngular](https://github.com/gianjey/IdentityRbacAngular) | Minimal API ASP.NET Core, .NET 10 | Client Angular, Bootstrap 5 |
| [IdentityRbacReact](https://github.com/gianjey/IdentityRbacReact) | Minimal API ASP.NET Core, .NET 10 | Client React, Bootstrap 5 |
| [IdentityRbacVue](https://github.com/gianjey/IdentityRbacVue) | Minimal API ASP.NET Core, .NET 10 | Client Vue, Bootstrap 5 |

## Come sono chiamate le cose

ASP.NET Identity conosce solo utenti e "role". Il progetto usa i role di Identity come privilegi e aggiunge sopra il livello dei gruppi:

| Concetto | Nel codice e nel database | Esempio |
| --- | --- | --- |
| Privilegio | Role di Identity, tabella `AspNetRoles` | `Articolo_Edit` |
| Ruolo | Gruppo, tabella `ApplicationGroups` | `Redattori` |
| Privilegi di un ruolo | `ApplicationGroupRoles` | `Redattori` → `Articolo_Read`, `Articolo_Create`, `Articolo_Edit` |
| Ruoli di un utente | `ApplicationUserGroups` | Mario → `Redattori` |
| Privilegi effettivi di un utente | `AspNetUserRoles`, calcolata dal programma | Mario → i tre privilegi sopra |

![Schema del database](DB/ER.jpg)

`ApplicationGroupRoles` e `ApplicationUserGroups` hanno la chiave esterna solo verso il gruppo: l'integrità verso privilegi e utenti è garantita dal codice (vedi "Errori corretti").

Utenti, privilegi e gruppi hanno chiavi intere invece delle stringhe che Identity usa in modo predefinito.

## Come funziona

1. L'amministratore crea i privilegi (`RolesAdmin`), li raggruppa in gruppi (`GroupsAdmin`) e assegna i gruppi agli utenti (`UsersAdmin`).
2. A ogni modifica `ApplicationGroupManager.RefreshUserGroupRoles` ricalcola i privilegi dell'utente: cancella le sue righe in `AspNetUserRoles` e inserisce l'unione dei privilegi di tutti i suoi gruppi. I privilegi quindi non si assegnano mai direttamente a un utente.
3. I controller chiedono il privilegio con l'attributo `[Authorize(Roles = "...")]`:

```csharp
[Authorize]
public class ArticoloController : Controller
{
    [Authorize(Roles = "Admin,Articolo_Read")]   // basta uno dei due privilegi
    public async Task<ActionResult> Index(...)

    [Authorize(Roles = "Articolo_Edit")]
    public async Task<ActionResult> Edit(int? id)
}
```

4. `Identity2_Rbac.AuthorizeAttribute` (in `CustomAttribute/`) sostituisce quello di MVC: chi non ha fatto l'accesso viene mandato alla pagina di login, chi l'ha fatto ma non ha il privilegio riceve **403**.
5. A ogni richiesta l'utente collegato e i suoi privilegi vengono riletti dal database (`Startup.Auth.cs`, `RefreshIdentityAsync`). Un privilegio tolto smette di valere subito, anche per chi è già collegato; un utente cancellato o che ha cambiato password viene scollegato dalle altre sessioni. L'intervallo si regola con `identityRefreshSeconds` in `Web.config` (0 = a ogni richiesta, costa qualche query in più per pagina).

Il menu mostra solo le voci permesse. Qui un utente del gruppo `Redattori`, senza le pagine di amministrazione:

![Elenco degli articoli visto da un redattore](Doc/img/articoli-redattore.png)

### Proteggere un nuovo controller

1. Scegliere i nomi dei privilegi, ad esempio `Fattura_Read` e `Fattura_Edit`, e metterli negli attributi `[Authorize(Roles = "...")]` delle azioni.
2. Creare gli stessi privilegi dalla pagina `RolesAdmin`.
3. Aggiungerli a uno o più gruppi dalla pagina `GroupsAdmin`.

## Le pagine di amministrazione

Sono riservate a chi ha il privilegio `Admin`.

| Privilegi | Gruppi |
| --- | --- |
| ![Elenco dei privilegi](Doc/img/privilegi.png) | ![Elenco dei gruppi](Doc/img/gruppi.png) |

L'utente si modifica scegliendo i gruppi a cui appartiene:

![Modifica di un utente](Doc/img/utente-modifica.png)

Tutti gli elenchi hanno ricerca, ordinamento per colonna e paginazione (`pageSize` in `Web.config`).

## Struttura del progetto

| Percorso | Contenuto |
| --- | --- |
| `Identity2_Rbac.sln` | Soluzione Visual Studio con l'unico progetto `Identity2_Rbac` |
| `Identity2_Rbac/App_Start/IdentityConfig.cs` | Gestori di utenti, privilegi e accesso, regole delle password, blocco, servizio di posta, creazione dei dati iniziali (`ApplicationDbInitializer`) |
| `Identity2_Rbac/App_Start/Startup.Auth.cs` | Cookie di accesso e rilettura di utente e privilegi a ogni richiesta |
| `Identity2_Rbac/Models/` | Classi di Identity e dei gruppi (`IdentityModels.cs`), logica dei gruppi (`ApplicationGroupManager.cs`, `ApplicationGroupStore.cs`), modelli delle pagine e il modello EDMX `ModelRbac.edmx` con le classi generate, usato per `Articolo` |
| `Identity2_Rbac/Controllers/`, `Views/` | Sette controller con le loro viste Razor: `Account`, `Manage`, `RolesAdmin`, `GroupsAdmin`, `UsersAdmin`, `Articolo`, `Home` |
| `Identity2_Rbac/CustomAttribute/AuthorizeAttribute.cs` | L'attributo che risponde 403 |
| `Identity2_Rbac/Utility/PagedListExtended.cs` | Paginazione degli elenchi |
| `Identity2_Rbac/Web.config` | Stringhe di connessione, `pageSize`, `identityRefreshSeconds`, posta |
| `packages/` | I pacchetti NuGet usati dal progetto |
| `DB/` | Schema del database (`ER.jpg`) e un backup del database del 2016 |
| `Doc/` | Copia in PDF dell'articolo da cui parte il progetto, le note originali del progetto (`Leggimi.txt`) e le immagini di questa pagina |
| `Test/prova_rbac.py` | Prove funzionali |

Versioni indicate in `packages.config`: ASP.NET MVC 5.2.3, ASP.NET Identity 2.2.4, Entity Framework 6.2.0, OWIN 4.2.3, Bootstrap 3.4.1, jQuery 3.7.1, PagedList.Mvc 4.5.0. I commenti nel codice e i messaggi dello script di prova sono in italiano.

## Installazione

Serve Visual Studio 2022 con il carico di lavoro "Sviluppo ASP.NET e Web", .NET Framework 4.8 e SQL Server (anche LocalDB o Express). I pacchetti NuGet sono già nella cartella `packages`.

1. Aprire `Identity2_Rbac.sln`.
2. In `Identity2_Rbac/Web.config` controllare le **due** stringhe di connessione, `DefaultConnection` (Identity) ed `EntitiesRbac` (tabella di esempio): devono puntare allo stesso database. Il valore predefinito è `(localdb)\MSSQLLocalDB`, database `aspnet-Identity2_Rbac`.
3. Avviare (il file di progetto imposta IIS Express su `http://localhost:5992/`). Se il database non esiste, il primo accesso lo crea con:
   - l'utente amministratore, nel gruppo `SuperAdmins` con il privilegio `Admin`;
   - la tabella di esempio `Articolo`, i privilegi `Articolo_Create`, `Articolo_Read`, `Articolo_Edit`, `Articolo_Delete` e il gruppo `Users` che li possiede.

In alternativa si può ripristinare `DB/aspnet-Identity2_Rbac-20160513053311.bak`.

Nome utente e password dell'amministratore iniziale sono in `ApplicationDbInitializer` (`App_Start/IdentityConfig.cs`): vanno cambiati prima di pubblicare l'applicazione.

![Pagina di accesso](Doc/img/login.png)

### Posta

La conferma dell'email e il cambio password inviano un link per posta. Il server SMTP si configura in `Web.config`, nella sezione `<system.net><mailSettings>` (c'è un esempio commentato). Senza configurazione non parte nessuna email e, solo per le richieste fatte dal computer locale, il link compare nella pagina: serve per provare l'applicazione in sviluppo.

## Regole da conoscere

- Password: almeno 8 caratteri con maiuscola, minuscola, cifra e simbolo.
- Dopo 5 password sbagliate l'utente resta bloccato 5 minuti. L'amministratore iniziale ha il blocco disattivato.
- Il privilegio `Admin` non si può rinominare né cancellare, e un amministratore non può cancellare il proprio utente.
- L'amministratore con il solo privilegio `Admin` legge gli articoli ma non li crea né li modifica: per farlo deve stare anche nel gruppo `Users`.
- Chi si registra da solo non ha gruppi, quindi nessun privilegio, finché un amministratore non glieli assegna.

## Errori corretti

Verifica del dicembre 2026. I primi 31 controlli falliti sul codice originale hanno portato a queste correzioni.

| Errore | Correzione |
| --- | --- |
| La pagina "password dimenticata" mostrava a chiunque il link per cambiare la password di un altro utente, amministratore compreso | Il link va solo nell'email; nella pagina compare solo in sviluppo |
| Password SMTP scritta in `IdentityConfig.cs` | Configurazione in `Web.config`, nessuna password nel sorgente |
| Un privilegio tolto restava valido fino a 30 minuti per chi era già collegato; un utente cancellato restava collegato | Utente e privilegi riletti a ogni richiesta |
| Cancellando un privilegio restavano righe orfane in `ApplicationGroupRoles` | Il privilegio viene prima tolto da tutti i gruppi |
| Il privilegio `Admin` si poteva cancellare o rinominare, e l'amministratore poteva cancellare se stesso: nessuno poteva più amministrare | Operazioni rifiutate |
| Creazione di privilegi e utenti senza controllo anti-CSRF | Aggiunto `[ValidateAntiForgeryToken]` |
| Gruppi senza nome o con nome doppio; un gruppo senza nome mandava in errore la modifica di tutti gli utenti | Nome obbligatorio e unico |
| Errore 500 creando un utente con password debole o email già usata, o modificandolo con dati non validi; l'errore di Identity veniva ignorato | Il form viene riproposto con il messaggio |
| Errore 500 su dettaglio, modifica o cancellazione di privilegi, gruppi, utenti e articoli inesistenti | Risposta 404 |
| Errore 500 salvando un articolo senza titolo o testo, o troppo lunghi | Controllo dei campi |
| Il blocco dopo 5 tentativi era configurato ma mai applicato | Attivato all'accesso |
| Su un database nuovo mancava la tabella `Articolo` e la pagina degli articoli andava in errore | Creata al primo avvio insieme ai privilegi di esempio |
| Il progetto puntava a .NET Framework 4.5, non più compilabile con Visual Studio 2022 | Portato a 4.8 |

## Prove

`Test/prova_rbac.py` esegue 129 controlli contro il sito in esecuzione e verifica il risultato direttamente nel database con `sqlcmd`: accessi e 403 per ogni combinazione di privilegi, ricalcolo dei privilegi quando cambiano gruppi e utenti, cancellazioni senza righe orfane, registrazione, cambio password, blocco dell'utente, protezione anti-CSRF. Crea e cancella da solo i propri dati, tutti con nome che inizia per `zz`.

```
set RBAC_ADMIN_USER=<email dell'amministratore>
set RBAC_ADMIN_PW=<password dell'amministratore>
python Test\prova_rbac.py http://localhost:5992 "(localdb)\MSSQLLocalDB" aspnet-Identity2_Rbac
```

Serve Python 3 e `sqlcmd`. Lo script modifica il database indicato e, nella parte sul blocco dell'utente, azzera i tentativi falliti dell'utente di prova: va usato solo su un database di sviluppo.

Esito sul codice attuale, con IIS Express e SQL Server 2019 LocalDB: 129 controlli superati su 129, sia sul database ripristinato dal backup sia su un database creato da zero.

Non provati: SQL Server in edizione completa o Express, l'accesso con provider esterni (Google, Facebook…, disattivati in `Startup.Auth.cs`), l'invio reale delle email e la scomparsa del link per le richieste non locali.

## Limiti noti

- Si può ancora restare senza amministratori togliendo il privilegio `Admin` dal gruppo `SuperAdmins`, oppure togliendo dal gruppo tutti gli utenti.
- I nomi dei privilegi sono scritti negli attributi `[Authorize]`: rinominare un privilegio dal sito senza aggiornare il codice lo rende inutile.
- Le cartelle `bin` e `obj` presenti nel repository contengono una compilazione vecchia: dopo aver scaricato il progetto va ricompilato.

## Riferimenti

Il progetto parte da questi articoli:

- [ASP.NET Identity 2.0: Implementing Group-Based Permissions Management](http://johnatten.com/2014/08/10/asp-net-identity-2-0-implementing-group-based-permissions-management/) (copia in `Doc/`)
- [ASP.NET Identity 2.0: Extending Identity Models and Using Integer Keys Instead of Strings](http://johnatten.com/2014/07/13/asp-net-identity-2-0-extending-identity-models-and-using-integer-keys-instead-of-strings/)
- [TypecastException/AspNetIdentity2GroupPermissions](https://github.com/TypecastException/AspNetIdentity2GroupPermissions)
- [Customizing profile information in ASP.NET Identity](https://blogs.msdn.microsoft.com/webdev/2013/10/16/customizing-profile-information-in-asp-net-identity-in-vs-2013-templates/)
