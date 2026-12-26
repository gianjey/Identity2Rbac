using Identity2_Rbac.Models;
using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;
using Microsoft.AspNet.Identity.EntityFramework;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Web;
using System.Web.Mvc;
using System.Collections.Generic;
using System;
using Identity2_Rbac.Utility;
using System.Web.Configuration;

namespace Identity2_Rbac.Controllers
{
    [Authorize(Roles = "Admin")]
    public class RolesAdminController : Controller
    {
        // Il privilegio che apre le pagine di amministrazione: il suo nome e' scritto negli
        // attributi [Authorize], quindi non puo' essere rinominato ne' cancellato.
        public const string AdminRoleName = "Admin";

        private ApplicationGroupManager _groupManager;
        public ApplicationGroupManager GroupManager
        {
            get
            {
                return _groupManager ?? (_groupManager = new ApplicationGroupManager());
            }
        }

        public RolesAdminController()
        {
        }

        public RolesAdminController(ApplicationUserManager userManager,
            ApplicationRoleManager roleManager)
        {
            UserManager = userManager;
            RoleManager = roleManager;
        }

        private ApplicationUserManager _userManager;
        public ApplicationUserManager UserManager
        {
            get
            {
                return _userManager ?? HttpContext.GetOwinContext().GetUserManager<ApplicationUserManager>();
            }
            set
            {
                _userManager = value;
            }
        }

        private ApplicationRoleManager _roleManager;
        public ApplicationRoleManager RoleManager
        {
            get
            {
                return _roleManager ?? HttpContext.GetOwinContext().Get<ApplicationRoleManager>();
            }
            private set
            {
                _roleManager = value;
            }
        }

        //
        // GET: /Roles/
        public async Task<ActionResult> Index(string sortOrder, string currentFilter, string searchString, int? page)
        {
            ViewBag.CurrentSort = sortOrder;
            ViewBag.idSortParm = String.IsNullOrEmpty(sortOrder) ? "Id_desc" : "";
            ViewBag.NameSortParm = sortOrder == "name" ? "name_desc" : "name";

            if (searchString != null)
            {
                page = 1;
            }
            else
            {
                searchString = currentFilter;
            }

            ViewBag.CurrentFilter = searchString;

            var roles = from r in RoleManager.Roles
                        select r;
            if (!String.IsNullOrEmpty(searchString))
            {
                roles = roles.Where(r => r.Name.Contains(searchString));
            }
            switch (sortOrder)
            {
                case "name_desc":
                    roles = roles.OrderByDescending(r => r.Name);
                    break;
                case "name":
                    roles = roles.OrderBy(r => r.Name);
                    break;
                case "Id_desc":
                    roles = roles.OrderByDescending(r => r.Id);
                    break;
                default:
                    roles = roles.OrderBy(r => r.Id);
                    break;
            }


            int pageSize;
            int.TryParse(WebConfigurationManager.AppSettings["pageSize"], out pageSize);
            int pageNumber = (page ?? 1);
            return View(await roles.ToPagedListAsync(pageNumber, pageSize));
        }

        //
        // GET: /Roles/Details/5
        public async Task<ActionResult> Details(int id)
        {
            if (id > 0)
            {
                var role = await RoleManager.FindByIdAsync(id);
                if (role == null)
                {
                    return HttpNotFound();
                }
                // Get the list of Users in this Role
                var users = new List<ApplicationUser>();

                // Get the list of Users in this Role
                foreach (var user in UserManager.Users.ToList())
                {
                    if (await UserManager.IsInRoleAsync(user.Id, role.Name))
                    {
                        users.Add(user);
                    }
                }

                ViewBag.Users = users;
                ViewBag.UserCount = users.Count();
                return View(role);
            }

            return new HttpStatusCodeResult(HttpStatusCode.BadRequest);
        }

        //
        // GET: /Roles/Create
        public ActionResult Create()
        {
            return View();
        }

        //
        // POST: /Roles/Create
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Create(RoleViewModel roleViewModel)
        {
            if (ModelState.IsValid)
            {
                var role = new ApplicationRole(roleViewModel.Name.Trim());
                var roleresult = await RoleManager.CreateAsync(role);
                if (!roleresult.Succeeded)
                {
                    ModelState.AddModelError("", roleresult.Errors.First());
                    return View(roleViewModel);
                }
                return RedirectToAction("Index");
            }
            return View(roleViewModel);
        }

        //
        // GET: /Roles/Edit/Admin
        public async Task<ActionResult> Edit(int id)
        {
            if (id > 0)
            {
                var role = await RoleManager.FindByIdAsync(id);
                if (role == null)
                {
                    return HttpNotFound();
                }
                RoleViewModel roleModel = new RoleViewModel { Id = role.Id, Name = role.Name };
                return View(roleModel);
            }

            return new HttpStatusCodeResult(HttpStatusCode.BadRequest);
        }

        //
        // POST: /Roles/Edit/5
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> Edit([Bind(Include = "Name,Id")] RoleViewModel roleModel)
        {
            if (ModelState.IsValid)
            {
                var role = await RoleManager.FindByIdAsync(roleModel.Id);
                if (role == null)
                {
                    return HttpNotFound();
                }
                string newName = roleModel.Name.Trim();
                if (role.Name == AdminRoleName && newName != AdminRoleName)
                {
                    ModelState.AddModelError("", "The " + AdminRoleName + " role cannot be renamed.");
                    return View(roleModel);
                }
                string oldName = role.Name;
                role.Name = newName;
                var result = await RoleManager.UpdateAsync(role);
                if (!result.Succeeded)
                {
                    role.Name = oldName;
                    ModelState.AddModelError("", result.Errors.First());
                    return View(roleModel);
                }
                return RedirectToAction("Index");
            }
            return View(roleModel);
        }

        //
        // GET: /Roles/Delete/5
        public async Task<ActionResult> Delete(int id)
        {
            if (id > 0)
            {
                var role = await RoleManager.FindByIdAsync(id);
                if (role == null)
                {
                    return HttpNotFound();
                }
                return View(role);
            }
            return new HttpStatusCodeResult(HttpStatusCode.BadRequest);
        }

        //
        // POST: /Roles/Delete/5
        [HttpPost, ActionName("Delete")]
        [ValidateAntiForgeryToken]
        public async Task<ActionResult> DeleteConfirmed(int id, string deleteUser)
        {
            if (ModelState.IsValid)
            {
                if (id > 0)
                {
                    var role = await RoleManager.FindByIdAsync(id);
                    if (role == null)
                    {
                        return HttpNotFound();
                    }
                    if (role.Name == AdminRoleName)
                    {
                        ModelState.AddModelError("", "The " + AdminRoleName + " role cannot be deleted.");
                        return View(role);
                    }

                    // Remove the role from every group first: the group/role table has no
                    // foreign key to the roles, so the rows would be left orphaned.
                    await this.GroupManager.RemoveRoleFromGroupsAsync(role.Id);

                    // The users lose the role through the cascade delete on AspNetUserRoles.
                    IdentityResult result = await RoleManager.DeleteAsync(role);
                    if (!result.Succeeded)
                    {
                        ModelState.AddModelError("", result.Errors.First());
                        return View(role);
                    }
                    return RedirectToAction("Index");
                }

                return new HttpStatusCodeResult(HttpStatusCode.BadRequest);
            }
            return View(await RoleManager.FindByIdAsync(id));
        }
    }
}
