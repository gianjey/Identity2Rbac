using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;
using Microsoft.Owin;
using Microsoft.Owin.Security.Cookies;
using Identity2_Rbac.Models;
using Owin;
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

namespace Identity2_Rbac
{
    public partial class Startup
    {
        // For more information on configuring authentication, please visit http://go.microsoft.com/fwlink/?LinkId=301864
        public void ConfigureAuth(IAppBuilder app)
        {
            // Configure the db context, user manager and role manager to use a single instance per request
            app.CreatePerOwinContext(ApplicationDbContext.Create);
            app.CreatePerOwinContext<ApplicationUserManager>(ApplicationUserManager.Create);
            app.CreatePerOwinContext<ApplicationRoleManager>(ApplicationRoleManager.Create);
            app.CreatePerOwinContext<ApplicationSignInManager>(ApplicationSignInManager.Create);

            // Ogni quanti secondi rileggere dal database l'utente e i suoi privilegi (0 = a ogni richiesta).
            // Se la chiave manca vale il comportamento standard di ASP.NET Identity: 30 minuti.
            int refreshSeconds;
            if (!int.TryParse(ConfigurationManager.AppSettings["identityRefreshSeconds"], out refreshSeconds) || refreshSeconds < 0)
            {
                refreshSeconds = 30 * 60;
            }
            TimeSpan refreshInterval = TimeSpan.FromSeconds(refreshSeconds);

            // Enable the application to use a cookie to store information for the signed in user
            // and to use a cookie to temporarily store information about a user logging in with a third party login provider
            // Configure the sign in cookie
            app.UseCookieAuthentication(new CookieAuthenticationOptions
            {
                AuthenticationType = DefaultAuthenticationTypes.ApplicationCookie,
                LoginPath = new PathString("/Account/Login"),
                Provider = new CookieAuthenticationProvider
                {
                    // A ogni richiesta (o ogni "identityRefreshSeconds" secondi) l'utente del cookie viene
                    // riletto dal database: cosi' i privilegi tolti o aggiunti valgono subito anche per chi
                    // ha gia' fatto l'accesso, e un utente cancellato o con la password cambiata viene escluso.
                    OnValidateIdentity = context => RefreshIdentityAsync(context, refreshInterval)
                }
            });
            app.UseExternalSignInCookie(DefaultAuthenticationTypes.ExternalCookie);

            // Enables the application to temporarily store user information when they are verifying the second factor in the two-factor authentication process.
            app.UseTwoFactorSignInCookie(DefaultAuthenticationTypes.TwoFactorCookie, TimeSpan.FromMinutes(5));

            // Enables the application to remember the second login verification factor such as phone or email.
            // Once you check this option, your second step of verification during the login process will be remembered on the device where you logged in from.
            // This is similar to the RememberMe option when you log in.
            app.UseTwoFactorRememberBrowserCookie(DefaultAuthenticationTypes.TwoFactorRememberBrowserCookie);

            // Uncomment the following lines to enable logging in with third party login providers
            //app.UseMicrosoftAccountAuthentication(
            //    clientId: "",
            //    clientSecret: "");

            //app.UseTwitterAuthentication(
            //   consumerKey: "",
            //   consumerSecret: "");

            //app.UseFacebookAuthentication(
            //   appId: "",
            //   appSecret: "");

            //app.UseGoogleAuthentication(
            //    clientId: "",
            //    clientSecret: "");
        }

        // Sostituisce SecurityStampValidator.OnValidateIdentity: quello standard, oltre ad aspettare
        // l'intervallo, lascia passare la richiesta in corso con i privilegi vecchi.
        private static async Task RefreshIdentityAsync(CookieValidateIdentityContext context, TimeSpan interval)
        {
            if (context.Identity == null)
            {
                return;
            }
            DateTimeOffset now = context.Options != null && context.Options.SystemClock != null
                ? context.Options.SystemClock.UtcNow
                : DateTimeOffset.UtcNow;
            DateTimeOffset? issued = context.Properties.IssuedUtc;
            if (issued != null && now.Subtract(issued.Value) <= interval)
            {
                return;
            }

            var manager = context.OwinContext.GetUserManager<ApplicationUserManager>();
            int userId;
            if (manager == null || !int.TryParse(context.Identity.GetUserId(), out userId))
            {
                return;
            }

            var user = await manager.FindByIdAsync(userId);
            string stamp = context.Identity.FindFirstValue("AspNet.Identity.SecurityStamp");
            if (user == null || stamp != await manager.GetSecurityStampAsync(userId))
            {
                // Utente cancellato, oppure password o login cambiati: il cookie non vale piu'
                context.RejectIdentity();
                context.OwinContext.Authentication.SignOut(context.Options.AuthenticationType);
                return;
            }

            ClaimsIdentity fresh = await user.GenerateUserIdentityAsync(manager);
            bool changed = !Claims(context.Identity).SetEquals(Claims(fresh));

            // La richiesta in corso usa subito i privilegi aggiornati...
            context.ReplaceIdentity(fresh);

            // ...e il cookie viene riemesso solo se e' cambiato qualcosa o se l'intervallo e' scaduto
            if (changed || interval > TimeSpan.Zero)
            {
                context.Properties.IssuedUtc = null;
                context.Properties.ExpiresUtc = null;
                context.OwinContext.Authentication.SignIn(context.Properties, fresh);
            }
        }

        private static HashSet<string> Claims(ClaimsIdentity identity)
        {
            return new HashSet<string>(identity.Claims.Select(c => c.Type + "=" + c.Value));
        }
    }
}