# Identity2Rbac

**English** | [Italiano](README.it.md)

A base for ASP.NET MVC 5 applications with role-based access control (RBAC): users, roles and privileges managed with ASP.NET Identity 2 on SQL Server.

The repository contains one Visual Studio solution with one web project: the pages to sign in and register, the administration pages for privileges, groups and users, and an example table (`Articolo`, "article") whose pages are protected by privileges. It also contains a script that tests the running site.

A user belongs to one or more **roles** (called *groups* here); each role collects **privileges**; each controller action declares which privilege is needed to run it.

![Editing a group: choosing the privileges the group grants](Doc/img/gruppo-modifica.png)

## The versions of this project

The same application exists in five repositories. This is the first one; the others are rewrites on .NET 10.

| Repository | Server | Interface |
| --- | --- | --- |
| **Identity2Rbac** (this one) | ASP.NET MVC 5, .NET Framework 4.8 | Razor views, Bootstrap 3 |
| [IdentityRbacCore](https://github.com/gianjey/IdentityRbacCore) | ASP.NET Core MVC, .NET 10 | Razor views, Bootstrap 5 |
| [IdentityRbacAngular](https://github.com/gianjey/IdentityRbacAngular) | ASP.NET Core minimal API, .NET 10 | Angular client, Bootstrap 5 |
| [IdentityRbacReact](https://github.com/gianjey/IdentityRbacReact) | ASP.NET Core minimal API, .NET 10 | React client, Bootstrap 5 |
| [IdentityRbacVue](https://github.com/gianjey/IdentityRbacVue) | ASP.NET Core minimal API, .NET 10 | Vue client, Bootstrap 5 |

## How things are named

ASP.NET Identity only knows users and "roles". The project uses Identity roles as privileges and adds the level of groups on top:

| Concept | In the code and in the database | Example |
| --- | --- | --- |
| Privilege | Identity role, table `AspNetRoles` | `Articolo_Edit` |
| Role | Group, table `ApplicationGroups` | `Redattori` (editors) |
| Privileges of a role | `ApplicationGroupRoles` | `Redattori` → `Articolo_Read`, `Articolo_Create`, `Articolo_Edit` |
| Roles of a user | `ApplicationUserGroups` | Mario → `Redattori` |
| Effective privileges of a user | `AspNetUserRoles`, computed by the program | Mario → the three privileges above |

![Database diagram](DB/ER.jpg)

`ApplicationGroupRoles` and `ApplicationUserGroups` have a foreign key only towards the group: integrity towards privileges and users is ensured by the code (see "Fixed errors").

Users, privileges and groups have integer keys instead of the strings Identity uses by default.

## How it works

1. The administrator creates the privileges (`RolesAdmin`), collects them in groups (`GroupsAdmin`) and assigns the groups to the users (`UsersAdmin`).
2. At every change `ApplicationGroupManager.RefreshUserGroupRoles` recomputes the privileges of the user: it deletes the user's rows in `AspNetUserRoles` and inserts the union of the privileges of all the user's groups. Privileges are therefore never assigned directly to a user.
3. Controllers ask for the privilege with the `[Authorize(Roles = "...")]` attribute:

```csharp
[Authorize]
public class ArticoloController : Controller
{
    [Authorize(Roles = "Admin,Articolo_Read")]   // one of the two privileges is enough
    public async Task<ActionResult> Index(...)

    [Authorize(Roles = "Articolo_Edit")]
    public async Task<ActionResult> Edit(int? id)
}
```

4. `Identity2_Rbac.AuthorizeAttribute` (in `CustomAttribute/`) replaces the MVC one: a visitor who is not signed in is sent to the login page, a signed-in user without the privilege gets **403**.
5. At every request the signed-in user and their privileges are read again from the database (`Startup.Auth.cs`, `RefreshIdentityAsync`). A removed privilege stops working at once, also for users who are already signed in; a user who was deleted or changed password is signed out of the other sessions. The interval is set with `identityRefreshSeconds` in `Web.config` (0 = at every request, which costs a few more queries per page).

The menu shows only the allowed entries. Here a user of the `Redattori` group, without the administration pages:

![List of articles as an editor sees it](Doc/img/articoli-redattore.png)

### Protecting a new controller

1. Choose the names of the privileges, for example `Fattura_Read` and `Fattura_Edit`, and put them in the `[Authorize(Roles = "...")]` attributes of the actions.
2. Create the same privileges from the `RolesAdmin` page.
3. Add them to one or more groups from the `GroupsAdmin` page.

## The administration pages

They are reserved to users with the `Admin` privilege.

| Privileges | Groups |
| --- | --- |
| ![List of privileges](Doc/img/privilegi.png) | ![List of groups](Doc/img/gruppi.png) |

A user is edited by choosing the groups the user belongs to:

![Editing a user](Doc/img/utente-modifica.png)

All lists have search, sorting by column and paging (`pageSize` in `Web.config`).

## Project structure

| Path | Content |
| --- | --- |
| `Identity2_Rbac.sln` | Visual Studio solution with the single project `Identity2_Rbac` |
| `Identity2_Rbac/App_Start/IdentityConfig.cs` | User, role and sign-in managers, password rules, lockout, email service, creation of the initial data (`ApplicationDbInitializer`) |
| `Identity2_Rbac/App_Start/Startup.Auth.cs` | Sign-in cookie and re-reading of user and privileges at every request |
| `Identity2_Rbac/Models/` | Identity classes and groups (`IdentityModels.cs`), group logic (`ApplicationGroupManager.cs`, `ApplicationGroupStore.cs`), page models, and the EDMX model `ModelRbac.edmx` with its generated classes, used for `Articolo` |
| `Identity2_Rbac/Controllers/`, `Views/` | Seven controllers with their Razor views: `Account`, `Manage`, `RolesAdmin`, `GroupsAdmin`, `UsersAdmin`, `Articolo`, `Home` |
| `Identity2_Rbac/CustomAttribute/AuthorizeAttribute.cs` | The attribute that answers 403 |
| `Identity2_Rbac/Utility/PagedListExtended.cs` | Paging of the lists |
| `Identity2_Rbac/Web.config` | Connection strings, `pageSize`, `identityRefreshSeconds`, mail |
| `packages/` | The NuGet packages the project uses |
| `DB/` | Database diagram (`ER.jpg`) and a backup of the database from 2016 |
| `Doc/` | PDF copy of the article the project starts from, the original notes of the project in Italian (`Leggimi.txt`) and the screenshots of this page |
| `Test/prova_rbac.py` | Functional tests |

Versions as stated in `packages.config`: ASP.NET MVC 5.2.3, ASP.NET Identity 2.2.4, Entity Framework 6.2.0, OWIN 4.2.3, Bootstrap 3.4.1, jQuery 3.7.1, PagedList.Mvc 4.5.0. Comments in the code and the messages of the test script are in Italian.

## Installation

Visual Studio 2022 with the "ASP.NET and web development" workload, .NET Framework 4.8 and SQL Server (LocalDB or Express are fine) are needed. The NuGet packages are already in the `packages` folder.

1. Open `Identity2_Rbac.sln`.
2. In `Identity2_Rbac/Web.config` check the **two** connection strings, `DefaultConnection` (Identity) and `EntitiesRbac` (example table): they must point to the same database. The default value is `(localdb)\MSSQLLocalDB`, database `aspnet-Identity2_Rbac`.
3. Start the project (the project file sets IIS Express on `http://localhost:5992/`). If the database does not exist, the first access creates it with:
   - the administrator user, in the `SuperAdmins` group with the `Admin` privilege;
   - the example table `Articolo`, the privileges `Articolo_Create`, `Articolo_Read`, `Articolo_Edit`, `Articolo_Delete` and the `Users` group that owns them.

As an alternative, `DB/aspnet-Identity2_Rbac-20160513053311.bak` can be restored.

User name and password of the initial administrator are in `ApplicationDbInitializer` (`App_Start/IdentityConfig.cs`): they must be changed before publishing the application.

![Login page](Doc/img/login.png)

### Mail

Email confirmation and password reset send a link by mail. The SMTP server is configured in `Web.config`, in the `<system.net><mailSettings>` section (there is a commented example). Without configuration no email is sent and, only for requests made from the local computer, the link appears in the page: this is for trying the application during development.

## Rules to know

- Password: at least 8 characters with uppercase, lowercase, digit and symbol.
- After 5 wrong passwords the user stays locked out for 5 minutes. The initial administrator has lockout disabled.
- The `Admin` privilege cannot be renamed or deleted, and an administrator cannot delete their own user.
- An administrator with only the `Admin` privilege reads the articles but does not create or edit them: to do so the administrator must also be in the `Users` group.
- Users who register by themselves have no groups, hence no privileges, until an administrator assigns them.

## Fixed errors

Review of December 2026. The first 31 checks that failed on the original code led to these fixes.

| Error | Fix |
| --- | --- |
| The "forgot password" page showed anyone the link to change the password of another user, administrator included | The link goes only in the email; it appears in the page only during development |
| SMTP password written in `IdentityConfig.cs` | Configuration in `Web.config`, no password in the source |
| A removed privilege stayed valid up to 30 minutes for users already signed in; a deleted user stayed signed in | User and privileges read again at every request |
| Deleting a privilege left orphan rows in `ApplicationGroupRoles` | The privilege is first removed from all groups |
| The `Admin` privilege could be deleted or renamed, and the administrator could delete themselves: nobody could administer any more | Operations refused |
| Creation of privileges and users without anti-CSRF check | `[ValidateAntiForgeryToken]` added |
| Groups without a name or with a duplicate name; a group without a name broke the editing of all users | Name required and unique |
| Error 500 when creating a user with a weak password or an email already in use, or editing a user with invalid data; the Identity error was ignored | The form is shown again with the message |
| Error 500 on details, edit or delete of privileges, groups, users and articles that do not exist | 404 response |
| Error 500 when saving an article without title or text, or with values too long | Field validation |
| The lockout after 5 attempts was configured but never applied | Enabled at sign-in |
| On a new database the `Articolo` table was missing and the articles page failed | Created at first start together with the example privileges |
| The project targeted .NET Framework 4.5, which Visual Studio 2022 can no longer build | Moved to 4.8 |

## Tests

`Test/prova_rbac.py` runs 129 checks against the running site and verifies the result directly in the database with `sqlcmd`: access and 403 for every combination of privileges, recomputation of privileges when groups and users change, deletions without orphan rows, registration, password change, user lockout, anti-CSRF protection. It creates and deletes its own data, all with names starting with `zz`.

```
set RBAC_ADMIN_USER=<administrator email>
set RBAC_ADMIN_PW=<administrator password>
python Test\prova_rbac.py http://localhost:5992 "(localdb)\MSSQLLocalDB" aspnet-Identity2_Rbac
```

Python 3 and `sqlcmd` are needed. The script changes the given database and, in the part about user lockout, resets the failed attempts of the test user: it must be used only on a development database.

Result on the current code, with IIS Express and SQL Server 2019 LocalDB: 129 checks passed out of 129, both on the database restored from the backup and on a database created from scratch.

Not tested: SQL Server in full or Express edition, sign-in with external providers (Google, Facebook…, disabled in `Startup.Auth.cs`), actual sending of emails and the absence of the link for non-local requests.

## Known limits

- It is still possible to end up without administrators by removing the `Admin` privilege from the `SuperAdmins` group, or by removing all users from the group.
- The names of the privileges are written in the `[Authorize]` attributes: renaming a privilege from the site without updating the code makes it useless.
- The `bin` and `obj` folders in the repository contain an old build: after downloading, the project must be rebuilt.

## References

The project starts from these articles:

- [ASP.NET Identity 2.0: Implementing Group-Based Permissions Management](http://johnatten.com/2014/08/10/asp-net-identity-2-0-implementing-group-based-permissions-management/) (copy in `Doc/`)
- [ASP.NET Identity 2.0: Extending Identity Models and Using Integer Keys Instead of Strings](http://johnatten.com/2014/07/13/asp-net-identity-2-0-extending-identity-models-and-using-integer-keys-instead-of-strings/)
- [TypecastException/AspNetIdentity2GroupPermissions](https://github.com/TypecastException/AspNetIdentity2GroupPermissions)
- [Customizing profile information in ASP.NET Identity](https://blogs.msdn.microsoft.com/webdev/2013/10/16/customizing-profile-information-in-asp-net-identity-in-vs-2013-templates/)
