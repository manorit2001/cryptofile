// Only fixed event identifiers are retained, never error objects or user data.
const allowed = new Set(['passkey_register_failed', 'passkey_unlock_failed', 'indexeddb_failed',
  'file_operation_failed', 'backup_export_failed', 'backup_restore_failed', 'recovery_failed',
  'drive_authorization_failed', 'drive_upload_failed', 'drive_disconnect_failed']);
const events = [];
export function recordDiagnostic(event) {
  if (!allowed.has(event)) return;
  events.push(event);
  if (events.length > 100) events.shift();
}
export const browserDiagnostics = () => events.slice();
export function clearBrowserDiagnostics() { events.length = 0; }
