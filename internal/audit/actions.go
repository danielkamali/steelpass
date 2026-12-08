package audit

// Actions is the closed list from docs/protocol.md §11. Append rejects
// anything else, so a typo can't create an event nobody filters for.
var Actions = []string{
	"auth.signin", "auth.fail", "auth.denied", "auth.lockout", "auth.reauth", "auth.signout",
	"session.end", "session.end_all",
	"vault.unlock", "vault.unlock_fail",
	"entry.create", "entry.edit", "entry.delete", "entry.reveal", "entry.copy",
	"folder.create", "folder.rename", "folder.share", "folder.role", "folder.revoke", "folder.rotate", "folder.rotate_prepare",
	"invite.create", "invite.renew", "invite.revoke", "invite.use",
	"user.role", "user.suspend", "user.force_signout", "user.remove",
	"device.enroll", "device.revoke", "device.revoke_all",
	"passkey.add", "passkey.rename", "passkey.remove",
	"mp.change", "directory.sign", "root.update",
	"approval.request", "approval.approve", "approval.reject", "approval.expire",
	"policy.change",
	"recovery.setup", "recovery.drill", "recovery.start", "recovery.cancel", "recovery.complete",
	"transfer.request", "transfer.accept", "transfer.cancel",
	"lockdown.start", "lockdown.lift", "lockdown.blocked",
	"backup.start", "backup.complete", "backup.fail", "backup.restore", "restore.test",
	"audit.verify", "audit.export",
	"org.bootstrap", "org.decommission_request", "org.decommission_cancel",
}

var known = func() map[string]bool {
	m := make(map[string]bool, len(Actions))
	for _, a := range Actions {
		m[a] = true
	}
	return m
}()
