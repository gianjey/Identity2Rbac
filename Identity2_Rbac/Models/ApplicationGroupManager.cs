using Microsoft.AspNet.Identity;
using Microsoft.AspNet.Identity.Owin;
using System;
using System.Collections.Generic;
using System.Data.Entity;
using System.Linq;
using System.Threading.Tasks;
using System.Web;


namespace Identity2_Rbac.Models
{
    public class ApplicationGroupManager
    {
        private ApplicationGroupStore _groupStore;
        private ApplicationDbContext _db;
        private ApplicationUserManager _userManager;
        private ApplicationRoleManager _roleManager;

        public ApplicationGroupManager()
        {
            _db = HttpContext.Current
                .GetOwinContext().Get<ApplicationDbContext>();
            _userManager = HttpContext.Current
                .GetOwinContext().GetUserManager<ApplicationUserManager>();
            _roleManager = HttpContext.Current
                .GetOwinContext().Get<ApplicationRoleManager>();
            _groupStore = new ApplicationGroupStore(_db);
        }


        public IQueryable<ApplicationGroup> Groups
        {
            get
            {
                return _groupStore.Groups;
            }
        }


        // Il nome del gruppo e' obbligatorio e non puo' essere usato da un altro gruppo.
        private IdentityResult ValidateGroup(ApplicationGroup group)
        {
            if (group == null)
            {
                throw new ArgumentNullException("group");
            }
            if (String.IsNullOrWhiteSpace(group.Name))
            {
                return IdentityResult.Failed("The group name is required.");
            }
            group.Name = group.Name.Trim();
            string name = group.Name;
            int id = group.Id;
            if (_groupStore.Groups.Any(g => g.Name == name && g.Id != id))
            {
                return IdentityResult.Failed("Group name " + name + " is already taken.");
            }
            return IdentityResult.Success;
        }


        public async Task<IdentityResult> CreateGroupAsync(ApplicationGroup group)
        {
            var validation = this.ValidateGroup(group);
            if (!validation.Succeeded)
            {
                return validation;
            }
            await _groupStore.CreateAsync(group);
            return IdentityResult.Success;
        }


        public IdentityResult CreateGroup(ApplicationGroup group)
        {
            var validation = this.ValidateGroup(group);
            if (!validation.Succeeded)
            {
                return validation;
            }
            _groupStore.Create(group);
            return IdentityResult.Success;
        }


        // Toglie un privilegio da tutti i gruppi: va chiamato prima di cancellare il privilegio,
        // perche' la tabella ApplicationGroupRoles non ha una chiave esterna verso AspNetRoles
        // e altrimenti resterebbero righe orfane.
        public async Task<IdentityResult> RemoveRoleFromGroupsAsync(int roleId)
        {
            var links = _db.Set<ApplicationGroupRole>();
            foreach (var link in await links.Where(gr => gr.ApplicationRoleId == roleId).ToListAsync())
            {
                links.Remove(link);
            }
            await _db.SaveChangesAsync();
            return IdentityResult.Success;
        }


        public IdentityResult SetGroupRoles(int groupId, params string[] roleNames)
        {
            // Clear all the roles associated with this group:
            var thisGroup = this.FindById(groupId);
            if (thisGroup == null)
            {
                return IdentityResult.Failed("Group not found.");
            }
            roleNames = roleNames ?? new string[] { };
            thisGroup.ApplicationRoles.Clear();
            _db.SaveChanges();

            // Add the new roles passed in:
            var newRoles = _roleManager.Roles.Where(r => roleNames.Contains(r.Name)).ToList();
            foreach(var role in newRoles)
            {
                thisGroup.ApplicationRoles.Add(new ApplicationGroupRole { ApplicationGroupId = groupId, ApplicationRoleId = role.Id });
            }
            _db.SaveChanges();

            // Reset the roles for all affected users:
            foreach(var groupUser in thisGroup.ApplicationUsers.ToList())
            {
                this.RefreshUserGroupRoles(groupUser.ApplicationUserId);
            }
            return IdentityResult.Success;
        }


        public async Task<IdentityResult> SetGroupRolesAsync(int groupId, params string[] roleNames)
        {
            // Clear all the roles associated with this group:
            var thisGroup = await this.FindByIdAsync(groupId);
            if (thisGroup == null)
            {
                return IdentityResult.Failed("Group not found.");
            }
            roleNames = roleNames ?? new string[] { };
            thisGroup.ApplicationRoles.Clear();
            await _db.SaveChangesAsync();

            // Add the new roles passed in:
            var newRoles = await _roleManager.Roles.Where(r => roleNames.Contains(r.Name)).ToListAsync();
            foreach (var role in newRoles)
            {
                thisGroup.ApplicationRoles.Add(new ApplicationGroupRole { ApplicationGroupId = groupId, ApplicationRoleId = role.Id });
            }
            await _db.SaveChangesAsync();

            // Reset the roles for all affected users:
            foreach (var groupUser in thisGroup.ApplicationUsers.ToList())
            {
                await this.RefreshUserGroupRolesAsync(groupUser.ApplicationUserId);
            }
            return IdentityResult.Success;
        }


        public async Task<IdentityResult> SetUserGroupsAsync(int userId, params int[] groupIds)
        {
            // Clear current group membership:
            var currentGroups = await this.GetUserGroupsAsync(userId);
            foreach (var group in currentGroups)
            {
                group.ApplicationUsers
                    .Remove(group.ApplicationUsers.FirstOrDefault(gr => gr.ApplicationUserId == userId));
            }
            await _db.SaveChangesAsync();

            // Add the user to the new groups:
            foreach (int groupId in (groupIds ?? new int[] { }).Distinct())
            {
                var newGroup = await this.FindByIdAsync(groupId);
                if (newGroup == null)
                {
                    continue;
                }
                newGroup.ApplicationUsers.Add(new ApplicationUserGroup { ApplicationUserId = userId, ApplicationGroupId = groupId });
            }
            await _db.SaveChangesAsync();

            await this.RefreshUserGroupRolesAsync(userId);
            return IdentityResult.Success;
        }


        public IdentityResult SetUserGroups(int userId, params int[] groupIds)
        {
            // Clear current group membership:
            var currentGroups = this.GetUserGroups(userId);
            foreach(var group in currentGroups)
            {
                group.ApplicationUsers
                    .Remove(group.ApplicationUsers.FirstOrDefault(gr => gr.ApplicationUserId == userId));
            }
            _db.SaveChanges();

            // Add the user to the new groups:
            foreach (int groupId in (groupIds ?? new int[] { }).Distinct())
            {
                var newGroup = this.FindById(groupId);
                if (newGroup == null)
                {
                    continue;
                }
                newGroup.ApplicationUsers.Add(new ApplicationUserGroup { ApplicationUserId = userId, ApplicationGroupId = groupId });
            }
            _db.SaveChanges();

            this.RefreshUserGroupRoles(userId);
            return IdentityResult.Success;
        }


        public IdentityResult RefreshUserGroupRoles(int userId)
        {
            var user = _userManager.FindById(userId);
            if(user == null)
            {
                throw new ArgumentNullException("User");
            }
            // Remove user from previous roles:
            var oldUserRoles = _userManager.GetRoles(userId);
            if(oldUserRoles.Count > 0)
            {
                var removed = _userManager.RemoveFromRoles(userId, oldUserRoles.ToArray());
                if (!removed.Succeeded)
                {
                    return removed;
                }
            }

            // Find teh roles this user is entitled to from group membership:
            var newGroupRoles = this.GetUserGroupRoles(userId);

            // Get the damn role names:
            var allRoles = _roleManager.Roles.ToList();
            var addTheseRoles = allRoles.Where(r => newGroupRoles.Any(gr => gr.ApplicationRoleId == r.Id));
            var roleNames = addTheseRoles.Select(n => n.Name).ToArray();

            // Add the user to the proper roles
            if (roleNames.Length == 0)
            {
                return IdentityResult.Success;
            }
            return _userManager.AddToRoles(userId, roleNames);
        }


        public async Task<IdentityResult> RefreshUserGroupRolesAsync(int userId)
        {
            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                throw new ArgumentNullException("User");
            }
            // Remove user from previous roles:
            var oldUserRoles = await _userManager.GetRolesAsync(userId);
            if (oldUserRoles.Count > 0)
            {
                var removed = await _userManager.RemoveFromRolesAsync(userId, oldUserRoles.ToArray());
                if (!removed.Succeeded)
                {
                    return removed;
                }
            }

            // Find the roles this user is entitled to from group membership:
            var newGroupRoles = await this.GetUserGroupRolesAsync(userId);

            // Get the damn role names:
            var allRoles = await _roleManager.Roles.ToListAsync();
            var addTheseRoles = allRoles.Where(r => newGroupRoles.Any(gr => gr.ApplicationRoleId == r.Id));
            var roleNames = addTheseRoles.Select(n => n.Name).ToArray();

            // Add the user to the proper roles
            if (roleNames.Length == 0)
            {
                return IdentityResult.Success;
            }
            return await _userManager.AddToRolesAsync(userId, roleNames);
        }


        public async Task<IdentityResult> DeleteGroupAsync(int groupId)
        {
            var group = await this.FindByIdAsync(groupId);
            if (group == null)
            {
                return IdentityResult.Failed("Group not found.");
            }

            var currentGroupMembers = (await this.GetGroupUsersAsync(groupId)).ToList();
            // remove the roles from the group:
            group.ApplicationRoles.Clear();

            // Remove all the users:
            group.ApplicationUsers.Clear();

            // Remove the group itself:
            _db.ApplicationGroups.Remove(group);

            await _db.SaveChangesAsync();

            // Reset all the user roles:
            foreach (var user in currentGroupMembers)
            {
                await this.RefreshUserGroupRolesAsync(user.Id);
            }
            return IdentityResult.Success;
        }


        public IdentityResult DeleteGroup(int groupId)
        {
            var group = this.FindById(groupId);
            if(group == null)
            {
                return IdentityResult.Failed("Group not found.");
            }

            var currentGroupMembers = this.GetGroupUsers(groupId).ToList();
            // remove the roles from the group:
            group.ApplicationRoles.Clear();

            // Remove all the users:
            group.ApplicationUsers.Clear();

            // Remove the group itself:
            _db.ApplicationGroups.Remove(group);

            _db.SaveChanges();

            // Reset all the user roles:
            foreach(var user in currentGroupMembers)
            {
                this.RefreshUserGroupRoles(user.Id);
            }
            return IdentityResult.Success;
        }


        public async Task<IdentityResult> UpdateGroupAsync(ApplicationGroup group)
        {
            var validation = this.ValidateGroup(group);
            if (!validation.Succeeded)
            {
                // Le modifiche rifiutate non devono restare nel contesto
                await _db.Entry(group).ReloadAsync();
                return validation;
            }
            await _groupStore.UpdateAsync(group);
            foreach (var groupUser in group.ApplicationUsers.ToList())
            {
                await this.RefreshUserGroupRolesAsync(groupUser.ApplicationUserId);
            }
            return IdentityResult.Success;
        }


        public IdentityResult UpdateGroup(ApplicationGroup group)
        {
            var validation = this.ValidateGroup(group);
            if (!validation.Succeeded)
            {
                // Le modifiche rifiutate non devono restare nel contesto
                _db.Entry(group).Reload();
                return validation;
            }
            _groupStore.Update(group);
            foreach(var groupUser in group.ApplicationUsers.ToList())
            {
                this.RefreshUserGroupRoles(groupUser.ApplicationUserId);
            }
            return IdentityResult.Success;
        }


        public IdentityResult ClearUserGroups(int userId)
        {
            return this.SetUserGroups(userId, new int[] { });
        }

        public async Task<IdentityResult> ClearUserGroupsAsync(int userId)
        {
            return await this.SetUserGroupsAsync(userId, new int[] { });
        }

        public async Task<IEnumerable<ApplicationGroup>> GetUserGroupsAsync(int userId)
        {
            var result = new List<ApplicationGroup>();
            var userGroups = (from g in this.Groups
                              where g.ApplicationUsers.Any(u => u.ApplicationUserId == userId)
                              select g).ToListAsync();
            return await userGroups;
        }

        public IEnumerable<ApplicationGroup> GetUserGroups(int userId)
        {
            var result = new List<ApplicationGroup>();
            var userGroups = (from g in this.Groups
                              where g.ApplicationUsers.Any(u => u.ApplicationUserId == userId)
                              select g).ToList();
            return userGroups;
        }

        public async Task<IEnumerable<ApplicationRole>> GetGroupRolesAsync(int groupId)
        {
            var grp = await _db.ApplicationGroups.FirstOrDefaultAsync(g => g.Id == groupId);
            if (grp == null)
            {
                return new List<ApplicationRole>();
            }
            var roles = await _roleManager.Roles.ToListAsync();
            var groupRoles = (from r in roles
                              where grp.ApplicationRoles.Any(ap => ap.ApplicationRoleId == r.Id)
                              select r).ToList();
            return groupRoles;
        }

        public IEnumerable<ApplicationRole> GetGroupRoles(int groupId)
        {
            var grp = _db.ApplicationGroups.FirstOrDefault(g => g.Id == groupId);
            if (grp == null)
            {
                return new List<ApplicationRole>();
            }
            var roles = _roleManager.Roles.ToList();
            var groupRoles = (from r in roles
                              where grp.ApplicationRoles.Any(ap => ap.ApplicationRoleId == r.Id)
                              select r).ToList();
            return groupRoles;
        }

        public IEnumerable<ApplicationUser> GetGroupUsers(int groupId)
        {
            var group = this.FindById(groupId);
            var users = new List<ApplicationUser>();
            foreach (var groupUser in group.ApplicationUsers)
            {
                var user = _db.Users.Find(groupUser.ApplicationUserId);
                if (user != null)
                {
                    users.Add(user);
                }
            }
            return users;
        }

        public async Task<IEnumerable<ApplicationUser>> GetGroupUsersAsync(int groupId)
        {
            var group = await this.FindByIdAsync(groupId);
            var users = new List<ApplicationUser>();
            foreach (var groupUser in group.ApplicationUsers)
            {
                var user = await _db.Users
                    .FirstOrDefaultAsync(u => u.Id == groupUser.ApplicationUserId);
                if (user != null)
                {
                    users.Add(user);
                }
            }
            return users;
        }

        public IEnumerable<ApplicationGroupRole> GetUserGroupRoles(int userId)
        {
            var userGroups = this.GetUserGroups(userId);
            var userGroupRoles = new List<ApplicationGroupRole>();
            foreach(var group in userGroups)
            {
                userGroupRoles.AddRange(group.ApplicationRoles.ToArray());
            }
            return userGroupRoles;
        }

        public async Task<IEnumerable<ApplicationGroupRole>> GetUserGroupRolesAsync(int userId)
        {
            var userGroups = await this.GetUserGroupsAsync(userId);
            var userGroupRoles = new List<ApplicationGroupRole>();
            foreach (var group in userGroups)
            {
                userGroupRoles.AddRange(group.ApplicationRoles.ToArray());
            }
            return userGroupRoles;
        }

        public async Task<ApplicationGroup> FindByIdAsync(int id)
        {
            return await _groupStore.FindByIdAsync(id);
        }

        public ApplicationGroup FindById(int id)
        {
            return _groupStore.FindById(id);
        }
    }
}