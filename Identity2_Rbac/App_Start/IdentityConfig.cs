using System.Linq;
using System.Security.Claims;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.EntityFramework;
using Microsoft.AspNet.Identity.Owin;
using Microsoft.Owin;
using Microsoft.Owin.Security;
using System;
using System.Collections.Generic;
using System.Data.Entity;
using System.Threading.Tasks;
using System.Web;
using Identity2_Rbac.Models;
using System.Net.Mail;
using System.Net;
using System.Net.Configuration;
using System.Configuration;

namespace Identity2_Rbac.Models
{
    // Configure the application user manager used in this application. UserManager is defined in ASP.NET Identity and is used by the application.
    public class ApplicationUserManager : UserManager<ApplicationUser, int>
    {
        public ApplicationUserManager(IUserStore<ApplicationUser, int> store)
            : base(store)
        {
        }

        public static ApplicationUserManager Create(IdentityFactoryOptions<ApplicationUserManager> options,
            IOwinContext context)
        {
            var manager = new ApplicationUserManager(new UserStore<ApplicationUser, ApplicationRole, int, ApplicationUserLogin, ApplicationUserRole, ApplicationUserClaim>(context.Get<ApplicationDbContext>()));
            // Configure validation logic for usernames
            manager.UserValidator = new UserValidator<ApplicationUser,int>(manager)
            {
                AllowOnlyAlphanumericUserNames = false,
                RequireUniqueEmail = true
            };
            // Configure validation logic for passwords
            manager.PasswordValidator = new PasswordValidator
            {
                RequiredLength = 8,
                RequireNonLetterOrDigit = true,
                RequireDigit = true,
                RequireLowercase = true,
                RequireUppercase = true,
            };
            // Configure user lockout defaults
            manager.UserLockoutEnabledByDefault = true;
            manager.DefaultAccountLockoutTimeSpan = TimeSpan.FromMinutes(5);
            manager.MaxFailedAccessAttemptsBeforeLockout = 5;
            // Register two factor authentication providers. This application uses Phone and Emails as a step of receiving a code for verifying the user
            // You can write your own provider and plug in here.
            //manager.RegisterTwoFactorProvider("PhoneCode", new PhoneNumberTokenProvider<ApplicationUser,int>
            //{
            //    MessageFormat = "Your security code is: {0}"
            //});
            manager.RegisterTwoFactorProvider("EmailCode", new EmailTokenProvider<ApplicationUser,int>
            {
                Subject = "SecurityCode",
                BodyFormat = "Your security code is {0}"
            });
            manager.EmailService = new EmailService();
            //manager.SmsService = new SmsService();
            var dataProtectionProvider = options.DataProtectionProvider;
            if (dataProtectionProvider != null)
            {
                manager.UserTokenProvider =
                    new DataProtectorTokenProvider<ApplicationUser,int>(dataProtectionProvider.Create("ASP.NET Identity"));
            }
            return manager;
        }
    }

    // Configure the RoleManager used in the application. RoleManager is defined in the ASP.NET Identity core assembly
    public class ApplicationRoleManager : RoleManager<ApplicationRole,int>
    {
        public ApplicationRoleManager(IRoleStore<ApplicationRole, int> roleStore)
            : base(roleStore)
        {
        }

        public static ApplicationRoleManager Create(IdentityFactoryOptions<ApplicationRoleManager> options, IOwinContext context)
        {
            return new ApplicationRoleManager(new ApplicationRoleStore(context.Get<ApplicationDbContext>()));
        }
    }

    public class EmailService : IIdentityMessageService
    {
        // Il server SMTP, le credenziali e il mittente si configurano in Web.config,
        // nella sezione <system.net><mailSettings><smtp>: nel codice non ci sono password.
        public static bool IsConfigured
        {
            get
            {
                var smtp = ConfigurationManager.GetSection("system.net/mailSettings/smtp") as SmtpSection;
                return smtp != null
                    && !String.IsNullOrEmpty(smtp.From)
                    && (smtp.DeliveryMethod != SmtpDeliveryMethod.Network || !String.IsNullOrEmpty(smtp.Network.Host));
            }
        }

        public async Task SendAsync(IdentityMessage message)
        {
            if (!IsConfigured)
            {
                // Senza configurazione la posta non parte. Solo in sviluppo (richieste dal computer
                // locale) AccountController mostra il link direttamente nella pagina.
                System.Diagnostics.Trace.TraceWarning("EmailService: SMTP non configurato, messaggio per {0} non inviato.", message.Destination);
                return;
            }

            using (var client = new SmtpClient())
            using (var mail = new MailMessage())
            {
                mail.To.Add(new MailAddress(message.Destination));
                mail.Subject = message.Subject;
                mail.Body = message.Body;
                mail.IsBodyHtml = true;
                await client.SendMailAsync(mail);
            }
        }
    }

    public class SmsService : IIdentityMessageService
    {
        public Task SendAsync(IdentityMessage message)
        {
            // Plug in your sms service here to send a text message.
            return Task.FromResult(0);
        }
    }

    // This is useful if you do not want to tear down the database each time you run the application.
    // public class ApplicationDbInitializer : DropCreateDatabaseAlways<ApplicationDbContext>
    // This example shows you how to create a new database if the Model changes
    public class ApplicationDbInitializer : CreateDatabaseIfNotExists<ApplicationDbContext> 
    {
        protected override void Seed(ApplicationDbContext context) {
            InitializeIdentityForEF(context);
            base.Seed(context);
        }

        //Create User=gianluca.moroni@feria.it with password=Feria@123456 in the Admin role        
        public static void InitializeIdentityForEF(ApplicationDbContext db) {
            var userManager = HttpContext.Current.GetOwinContext().GetUserManager<ApplicationUserManager>();
            var roleManager = HttpContext.Current.GetOwinContext().Get<ApplicationRoleManager>();
            const string userName = "gianluca.moroni@feria.it";
            const string password = "Feria@123456";
            const string roleName = "Admin";
            const string name = "admin";
            const string surname = "adminexample";

            //Create Role Admin if it does not exist
            var role = roleManager.FindByName(roleName);
            if (role == null) {
                role = new ApplicationRole(roleName);
                var roleresult = roleManager.Create(role);
            }

            var user = userManager.FindByName(userName);
            if (user == null) {
                user = new ApplicationUser { UserName = userName, Email = userName, EmailConfirmed = true, Name = name, SurName = surname };
                var result = userManager.Create(user, password);
                result = userManager.SetLockoutEnabled(user.Id, false);

            }

            var groupManager = new ApplicationGroupManager();
            var newGroup = new ApplicationGroup("SuperAdmins", "Full Access to All");

            groupManager.CreateGroup(newGroup);
            groupManager.SetUserGroups(user.Id, new int[] { newGroup.Id });
            groupManager.SetGroupRoles(newGroup.Id, new string[] { role.Name });

            // Esempio di utilizzo: la tabella Articolo (letta da EntitiesRbac, che e' database-first
            // e quindi non la crea da solo), i suoi quattro privilegi e il gruppo "Users" che li possiede.
            db.Database.ExecuteSqlCommand(
                @"IF OBJECT_ID(N'dbo.Articolo') IS NULL
                  CREATE TABLE dbo.Articolo (
                      id int IDENTITY(1,1) NOT NULL CONSTRAINT PK_Articolo PRIMARY KEY,
                      Titolo nvarchar(50) NOT NULL,
                      Testo nvarchar(255) NOT NULL)");

            string[] articoloRoles = { "Articolo_Create", "Articolo_Read", "Articolo_Edit", "Articolo_Delete" };
            foreach (string articoloRole in articoloRoles)
            {
                if (roleManager.FindByName(articoloRole) == null)
                {
                    roleManager.Create(new ApplicationRole(articoloRole));
                }
            }
            var usersGroup = new ApplicationGroup("Users", "Users");
            groupManager.CreateGroup(usersGroup);
            groupManager.SetGroupRoles(usersGroup.Id, articoloRoles);
        }
    }

    public class ApplicationSignInManager : SignInManager<ApplicationUser, int>
    {
        public ApplicationSignInManager(ApplicationUserManager userManager, IAuthenticationManager authenticationManager) : 
            base(userManager, authenticationManager) { }

        public override Task<ClaimsIdentity> CreateUserIdentityAsync(ApplicationUser user)
        {
            return user.GenerateUserIdentityAsync((ApplicationUserManager)UserManager);
        }

        public static ApplicationSignInManager Create(IdentityFactoryOptions<ApplicationSignInManager> options, IOwinContext context)
        {
            return new ApplicationSignInManager(context.GetUserManager<ApplicationUserManager>(), context.Authentication);
        }
    }
}