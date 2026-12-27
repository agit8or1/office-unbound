// Plain-language names for the typed actions (ics/ics/actions.py ActionType). The identifier itself is never hidden: detail panels,
// the audit log and tooltips keep it, so troubleshooting still works with the exact value.
export const ACTION_NAMES: Record<string, string> = {
  'endpoint.register': 'Connect infrastructure', 'endpoint.update': 'Update infrastructure connection', 'endpoint.remove': 'Remove infrastructure connection',
  'endpoint.disable': 'Pause infrastructure connection', 'endpoint.enable': 'Resume infrastructure connection', 'inventory.refresh': 'Refresh inventory',
  'user.create': 'Create platform administrator', 'user.set_role': 'Change administrator role', 'user.invite': 'Invite platform administrator',
  'user.revoke_invite': 'Revoke invitation', 'user.disable': 'Disable platform administrator', 'user.enable': 'Enable platform administrator',
  'user.revoke_sessions': 'Sign administrator out everywhere',
  'node.enroll': 'Enroll guest agent', 'node.decommission': 'Decommission guest agent', 'node.forget': 'Remove decommissioned guest agent',
  'check.create': 'Add health check', 'check.set_enabled': 'Turn health check on or off', 'check.bind_remediation': 'Attach automatic fix to check', 'check.delete': 'Delete health check',
  'maintenance.create': 'Schedule maintenance', 'maintenance.cancel': 'Cancel maintenance', 'maintenance.delete': 'Delete maintenance window',
  'alert_channel.create': 'Add alert channel', 'alert_channel.test': 'Send test alert', 'alert_channel.delete': 'Delete alert channel',
  'incident.ack': 'Acknowledge incident', 'incident.dismiss': 'Dismiss incident', 'incident.forget': 'Remove closed incident', 'runbook.execute': 'Run maintenance task',
  'idm.stack.register': 'Register directory', 'idm.user.create': 'Create user', 'idm.user.update_groups': 'Change user groups', 'idm.user.disable': 'Disable user',
  'idm.user.enable': 'Enable user', 'idm.user.delete': 'Delete user', 'idm.user.reset_credentials': 'Reset user sign-in', 'idm.reconcile': 'Reconcile directory',
  'idm.user.devices': 'Manage user devices', 'idm.user.set_extension': 'Set phone extension', 'idm.user.issue_sip_credential': 'Issue phone credential',
  'idm.user.set_aliases': 'Set email aliases', 'idm.shared_mailbox.create': 'Create shared mailbox', 'idm.shared_mailbox.delete': 'Delete shared mailbox',
  'idm.shared_mailbox.grant': 'Grant shared mailbox access', 'idm.shared_mailbox.revoke': 'Revoke shared mailbox access',
  'idm.user.set_mail_quota': 'Set mailbox size', 'idm.user.set_storage_quota': 'Set file storage size',
  'deployment.create': 'Create deployment', 'deployment.change': 'Update deployment', 'deployment.destroy': 'Remove deployment',
  'deployment.snapshots.prune': 'Clean up deployment snapshots', 'deployment.rollback': 'Roll back deployment', 'deployment.forget': 'Remove destroyed deployment from the list', 'deployment.public.publish': 'Publish public names again', 'demo.deployment.mark': 'Mark demo deployment',
  'plan.archive': 'Archive plan',
  'provider.provision.plan_preview': 'Preview infrastructure access setup', 'provider.provision.apply': 'Set up infrastructure access',
  'provider.provision.package': 'Build access setup package', 'provider.credential.import': 'Import infrastructure credential',
  'provider.permissions.reconcile': 'Repair infrastructure permissions', 'provider.token.rotate': 'Rotate infrastructure token',
  'provider.token.revoke': 'Revoke infrastructure token', 'provider.cleanup': 'Clean up infrastructure leftovers', 'provider.scope.change': 'Change infrastructure access',
  'provider.scope.package': 'Build access change package', 'provider.ssh.discover': 'Discover cluster over SSH', 'provider.ssh.preview': 'Preview SSH setup',
  'provider.ssh_onboard': 'Connect cluster over SSH', 'provider.ssh_offboard': 'Disconnect SSH-connected cluster', 'provider.ssh.helper': 'Install SSH helper',
  'provider.ssh.narrow': 'Narrow SSH access', 'provider.ssh.sdn_preview': 'Dry-run network isolation setup on a node',
  'provider.ssh.sdn_prepare': 'Prepare a node for network isolation',
  'credential.create': 'Add credential', 'credential.replace': 'Replace credential', 'credential.rotate': 'Rotate credential', 'credential.revoke': 'Revoke credential',
  'credential.test': 'Test credential',
  'customer.create': 'Create tenant', 'customer.update': 'Update tenant', 'operator.set_scope': 'Set operator tenant scope', 'settings.tenancy.set': 'Change tenancy mode',
  'backup.policy.create': 'Add backup policy', 'backup.policy.update': 'Update backup policy', 'backup.run': 'Run backup', 'backup.verify': 'Verify backup', 'backup.prune': 'Clean up backups',
  'release.promote': 'Install update', 'image.import': 'Import image', 'guest.remove': 'Remove virtual machine', 'guest.power': 'Power virtual machine on or off',
  'settings.network.update': 'Update network settings', 'settings.management.update': 'Update management network', 'gateway.certificates.issue': 'Issue certificates',
  'directory.account.set': 'Update user account', 'directory.account.lock': 'Lock or unlock user account', 'directory.account.delete': 'Delete user account',
  'directory.account.wipe_devices': 'Remote wipe of mobile devices', 'directory.mailbox.retire': 'Retire kept mailbox',
  'directory.group.create': 'Create group', 'directory.group.update': 'Rename or describe group', 'directory.group.delete': 'Delete group',
  'directory.group.set_members': 'Change group members', 'directory.group.set_mail': 'Change group mail address', 'directory.branding.set': 'Change colour and logo',
  'directory.account.set_aliases': 'Set other email addresses', 'directory.account.set_mail_quota': 'Set mailbox size',
  'directory.account.set_storage_quota': 'Set file storage size', 'directory.shared_mailbox.create': 'Create shared mailbox',
  'directory.shared_mailbox.delete': 'Delete shared mailbox', 'directory.shared_mailbox.grant': 'Give access to shared mailbox',
  'directory.shared_mailbox.revoke': 'Take away shared mailbox access',
  'msp.client.create': 'Add MSP client', 'msp.client.set_permissions': 'Change MSP client permissions', 'msp.client.rotate': 'Rotate MSP client secret',
  'msp.client.revoke': 'Revoke MSP client', 'msp.stack.link': 'Link MSP stack',
  'patch_ring.set': 'Move deployment to a patch ring', 'rollout.create': 'Start staged rollout', 'rollout.pause': 'Pause rollout',
  'rollout.resume': 'Resume rollout', 'rollout.abort': 'Abort rollout',
}

/** "deployment.change" -> "Update deployment"; unknown identifiers become readable words instead of failing. */
export function actionName(action: string | null | undefined): string {
  if (!action) return '-'
  const k = ACTION_NAMES[action]
  if (k) return k
  const words = action.split(/[._]/).filter(Boolean)
  const s = words.join(' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

// Parameter keys that name what an action works on, most specific first. Values are shown as given; nothing is looked up or guessed.
const TARGET_KEYS = ['deployment_id', 'deployment', 'slug', 'username', 'uid', 'user', 'mailbox', 'name', 'endpoint_name', 'check_name', 'tenant', 'customer', 'node', 'vmid', 'release', 'version']

/** What a plan's action targets, from its parameters, or null when the parameters do not say. */
export function targetOf(params: Record<string, unknown> | null | undefined): string | null {
  if (!params) return null
  for (const k of TARGET_KEYS) {
    const v = params[k]
    if ((typeof v === 'string' && v.trim()) || typeof v === 'number') return String(v)
  }
  return null
}
