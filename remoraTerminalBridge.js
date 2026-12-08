/**
 * RemoraHQ - Terminal Bridge MeshCentral plugin.
 *
 * Server-side validator + correlation issuer for RemoraHQ terminal sessions.
 * Pairs with the Terminal UI in RC-12.1+ that opens the actual meshrelay
 * WebSocket using the {sessionId, relayUrl, protocol} this plugin issues.
 *
 * Responsibilities:
 *   1. Validate input — shell choice against an allow-list, context value,
 *      nodeId shape.
 *   2. For context='system' — verify the supplied TOTP token against the
 *      calling user's `otpsecret` via `otplib` (same scheme Mesh uses for
 *      login 2FA). Rejection surfaces as result:'error', error:'2fa-failed'.
 *   3. Map (shell, context) → Mesh native terminal protocol number
 *      (see PROTOCOL_MAP below). Build a relayUrl pointing at Mesh's native
 *      meshrelay.ashx using the proper `browser=1&p=<N>&nodeid&id` shape.
 *      The browser session cookie carries `auth` — Mesh's relay handler
 *      pairs the browser-side WS with the agent tunnel by `id`.
 *   4. Dispatch an audit event so security/compliance can trace every
 *      terminal-open.
 *
 * Wire protocol:
 *   client → server: {
 *     action: 'plugin', plugin: 'remoraTerminalBridge',
 *     pluginaction: 'open',
 *     nodeId: '<node//...>',
 *     shell: 'cmd' | 'powershell' | 'bash' | 'zsh',
 *     context: 'user' | 'system',
 *     totpToken?: '<6-digit-string>',
 *     tag, responseid
 *   }
 *   server → client (ok): {
 *     result: 'ok',
 *     sessionId, relayUrl, protocol,
 *     agentTunnel: { nodeId, value, remoraOperator? }
 *   }
 *   server → client (err): { result:'error', error:'<slug>' }
 *
 * Changelog:
 *   0.10.0 - Remote Install no longer requires a TOTP step-up. Permission,
 *     per-group authorization, rate limits, duplicate checks and DPAPI remain.
 *   0.9.0 (2026-06-10) - Disconnect device session (N.1 #12 part-2):
 *     - New serveraction endDeviceSession: force-disconnect another user's live
 *       session (kvm/terminal/files) on a node. Gated by the RemoraHQ flag
 *       canManageDeviceSessions (resolveRemoraFlag, fail-closed; super-admin
 *       implicit, grantable to e.g. department heads). RBAC defense-in-depth via
 *       GetNodeWithRights (caller must SEE the node — no cross-group reach).
 *     - The agent self-gates endtunnel: it only closes ANOTHER user's tunnel
 *       when rights==0xFFFFFFFF (meshcore.js). After the flag check this handler
 *       legitimately sends full rights, so a non-full-admin grantee can act while
 *       a raw operator (real rights) cannot. Mirrors the native endtunnel wire
 *       (action='msg' -> type='endtunnel'). Audited (status denied/success).
 *     - Also syncs PLUGIN_VERSION (was 0.7.0, lagged config 0.8.0) to 0.9.0.
 *   0.8.0 (2026-06-10) - Duplicate-agent install guard (RINST-1 #14):
 *     - riFindExistingNode scans ALL nodes (db.GetAllType('node'), cross-group —
 *       NOT gated by the operator's visible groups, since the duplicate may sit
 *       in a group they cannot see, which is the incident) and matches the typed
 *       host (hostname → name/rname/host ignoring domain; IP → host/ip exact).
 *     - remoteInstall.run now hard-blocks a redundant push with error
 *       'agent_exists' (fail-closed: scan failure → 'dup_check_failed', refuse).
 *       Audit status 'blocked'. The foreign group name is NEVER leaked — it is
 *       returned only when the operator can already see that group (existingGroup
 *       set only if visible).
 *     - remoteInstall.reachability returns an advisory { existing, existingVisible,
 *       existingGroup } so the UI can warn before a TOTP is spent (non-fatal).
 *     - replyError gains an optional meta object (merged into the error frame).
 *   0.7.0 (2026-06-04) - Role-default + per-user override enforce (RC-15.M.2):
 *     - hasSystemTerminalPermission / hasRemoteInstallPermission now resolve the
 *       effective flag as override (grants[user][flag], tri-state) ?? roleDefault
 *       [role][flag] ?? false, instead of reading grants[user._id] only. Mirrors
 *       remoraCore 0.13.0 (M.1) which stores the roleDefaults map.
 *     - Server-side RemoraHQ role derivation (deriveRemoraRole): siteadmin bits
 *       + marker-usergroup membership (RemoraHQ Operators/Viewers, resolved by
 *       NAME via webserver.userGroups). Mirrors siteadminToRole in
 *       src/lib/contracts|utils/role.ts. auditor is treated as viewer here (it
 *       never carries these flags by default; an explicit per-user override
 *       always wins regardless). Super-admin implicit-all, fail-closed.
 *     - No behavioural change until a super-admin sets a role default (no setter
 *       UI before slot M.5): with empty roleDefaults, effective == override ==
 *       prior behaviour.
 *   0.6.1 (2026-06-04) - Remote Install authz hardening (RC-15.N SECURITY):
 *     - Per-mesh authz on the target Machine Group. remoteInstall.run and
 *       remoteInstall.reachability now require MESHRIGHT_EDITMESH (bit 1) on
 *       the groupId via webserver.GetMeshRights — the same right the native
 *       /meshagents installer download enforces. Super-admin implicit,
 *       fail-closed. Closes a cross-mesh privilege-escalation: previously any
 *       holder of canRemoteInstall could push an agent into ANY group (the
 *       "only visible groups" rule was client-side only).
 *     - remoteInstall.reachability now also requires groupId and is rate-limited
 *       (separate per-actor bucket) — closes the free-form WinRM-Negotiate
 *       credential-relay sink that ran with no authz / no throttle.
 *   0.6.0 (2026-06-03) - Remote Install reachability + push (RC-15.14):
 *     - New pluginactions remoteInstall.reachability (ICMP Test-Connection +
 *       WinRM Negotiate bind with the stored push cred) and remoteInstall.run
 *       (the actual WAC-style push). Both gated by canRemoteInstall
 *       (hasRemoteInstallPermission, super-admin implicit, fail-closed); run
 *       additionally requires a TOTP step-up (fresh token or a valid grant for
 *       actor+host, 15-min TTL) and is per-actor rate-limited (20/min).
 *     - run generates the per-group MeshAgent installer SERVER-SIDE via
 *       meshServer.exeHandler.streamExeWithMeshPolicy into a temp file under
 *       datapath (no HTTP, so nginx/TLSOffload is irrelevant), then over ONE
 *       WinRM PSSession copies it to the target (Copy-Item -ToSession) and runs
 *       `<agent>.exe -fullinstall`, cleaning up both ends. The .msh policy
 *       mirrors the native /meshagents path for the connectivity-critical
 *       fields (MeshName/Type/ID, ServerID, MeshServer wss URL, InstallFlags);
 *       optional domain agentcustomization branding is not replicated yet.
 *     - All push events audited (etype 'remote-install') with host/group/exit.
 *   0.5.1 (2026-06-03) - fix: testAccount reply field collision (RC-15.13):
 *     - handleRiTestAccount returned the test outcome under `result`, which
 *       collided with the protocol envelope `result:'ok'` set by reply() —
 *       Object.assign let the payload clobber the 'ok' marker, so a client
 *       checking `data.result === 'ok'` saw 'winrm-ok'/'decrypt-ok' instead and
 *       treated success as failure. Renamed the payload field to `testResult`.
 *   0.5.0 (2026-06-03) - Remote Install cred vault (RC-15.13):
 *     - New super-admin-only pluginactions remoteInstall.setAccount /
 *       .accountStatus / .testAccount manage the per-server push service
 *       account used by the upcoming Remote Install (WAC-style WinRM push,
 *       RC-15.14). The password is encrypted with Windows DPAPI
 *       (DataProtectionScope.LocalMachine) via a spawned powershell.exe and
 *       stored as a base64 blob in a LOCAL file under meshServer.datapath
 *       (remora-remoteinstall.json) — never in the (Mongo-replicated) DB, so a
 *       blob cannot leak to a peer region server (DPAPI is machine-bound
 *       anyway). Plaintext never touches disk, logs, or the wire: set reads it
 *       from powershell stdin; test decrypts + builds the PSCredential inside
 *       the same powershell process. testAccount optionally runs a Negotiate
 *       Invoke-Command against a host to validate the credential end-to-end.
 *       Gated by isSuperAdmin (fail-closed). The canRemoteInstall flag that
 *       gates operator USE of the push lives in remoraCore REMORA_PERMISSION_FLAGS
 *       (v0.12.6) and is enforced in RC-15.14.
 *   0.4.0 (2026-06-02) - server-side RBAC enforcement of SYSTEM terminal (RC-15.A.1):
 *     - context='system' now verifies `canUseSystemTerminal` from the
 *       `remoraPermissions` site-doc (super-admins implicit) BEFORE issuing the
 *       rauth cookie. Until now this was UI-only (TerminalToolbar hid the menu);
 *       a raw `context=system` command sent past the UI still got a cookie. The
 *       open flow moved into a hoisted proceedOpen() so the async grant lookup
 *       gates it. Denied opens dispatch an audit event (status:'denied',
 *       error:'permission_denied'). Fail-closed on missing DB access.
 *       user/operator contexts unchanged.
 *   0.3.3 (2026-06-01) - drop signed operator grant + meshuser.js patch:
 *     - The operator UPN is no longer resolved or carried by the plugin. The
 *       agent derives the identity from the server-authenticated tunnel
 *       `username` (Mesh sets command.username = user.name natively in
 *       meshrelay.js; the browser cannot forge it) as `<sam>@<USERDNSDOMAIN>`,
 *       relying on the LDAP `ldapUserName` = sAMAccountName mapping. The plugin
 *       now only flags `agentTunnel.remoraOperator` and keeps the TOTP gate.
 *       Removes resolveOperatorUpn + the signed `remoraOperatorGrant` cookie and
 *       the companion meshuser.js patch. See meshcore.js mod 1.1.5.
 *   0.3.2 (2026-06-01) - signed operator UPN grant (SUPERSEDED by 0.3.3):
 *     - Included the server-resolved operator UPN inside a signed grant for a
 *       meshuser.js injector. Abandoned — the native tunnel username is enough.
 *   0.3.1 (2026-06-01) - operator identity source hardening (SUPERSEDED):
 *     - Added `agentTunnel.remoraOperator` + a signed grant for a meshuser.js
 *       injector. Abandoned in 0.3.3 (patch was fragile and crashed meshuser.js).
 *   0.3.0 (2026-06-01) - operator terminal context (RC-14.27):
 *     - ALLOWED_CONTEXTS gains 'operator'; PROTOCOL_MAP maps cmd|operator→1
 *       and powershell|operator→6 (Windows admin shell, same as 'system').
 *     - 'operator' is TOTP-gated identically to 'system'. The shell runs under
 *       the calling operator's AD identity via S4U2Self — the agent derives the
 *       identity from the server-injected `remoraOperatorUpn` field (added by
 *       meshuser.js from the authenticated user object after rights checks) and
 *       only checks the browser `xoptions.remoraOperator` flag to SELECT the
 *       mode, so the browser cannot choose the identity. See meshcore.js mod
 *       1.1.4.
 *   0.1.2 (2026-05-17) - wake the agent via tunnel msg:
 *     - Compute `rauth` cookie via meshServer.encodeCookie({ruserid:user._id}
 *       , loginCookieEncryptionKey). Mesh's relay handler validates it with
 *       decodeCookie(..., 240) (4-hour TTL).
 *     - Return `agentTunnel` payload so the transport layer can dispatch
 *       `{action:'msg',type:'tunnel',nodeid,value,usage:1}` via control.ashx
 *       — without this, the agent never connects to the relay, the browser
 *       side waits alone and Mesh drops it after ~30 s (code 1005).
 *     - Reject unauthenticated callers (rcookie requires user._id).
 *   0.1.1 (2026-05-17) - real Mesh terminal protocol:
 *     - PROTOCOL_MAP for shell+context → Mesh protocol number (1/6/8/9)
 *     - relayUrl now uses `browser=1&p=<N>&nodeid&id` (no junk shell/context
 *       params, no `p=2` which is desktop). Same-origin session cookie
 *       carries auth automatically.
 *     - response payload extended with `protocol` so the frontend can
 *       send the matching {protocol,cols,rows,type:'options'} handshake.
 *   0.1.0 (2026-05-16) - initial release, mock relay URL.
 */

'use strict';

var crypto = require('crypto');
var fs = require('fs');
var path = require('path');

var PLUGIN_SHORT_NAME = 'remoraTerminalBridge';
var PLUGIN_VERSION = '0.18.2';
var ALLOWED_SHELLS = ['cmd', 'powershell', 'bash', 'zsh'];
// Only native User terminal contexts are issued by this plugin.
var REMORA_PERMISSIONS_DOC_ID = 'remoraPermissions';
function isSuperAdmin(user) { return !!user && user.siteadmin === 0xFFFFFFFF; }

// RC-15.M.2 — server-side RemoraHQ role derivation for role-default flag
// resolution. Marker usergroup NAMES must match src/lib/utils/role.ts
// REMORA_MARKER_UGRP_NAMES (Mesh assigns random ugrp ids, so we resolve by name
// against webserver.userGroups). Siteadmin-bit subset mirrors role.ts.
var REMORA_MARKER_OPERATOR = 'RemoraHQ Operators';
var REMORA_MARKER_VIEWER = 'RemoraHQ Viewers';
var SITERIGHT_LOCKED = 32;
var SITERIGHT_MANAGEUSERS = 2;
var SITERIGHT_USERGROUPS = 256;

// RC-15.13 — Remote Install push-account vault.
// The push service account password is encrypted with Windows DPAPI
// (LocalMachine scope) and kept in a LOCAL file under meshServer.datapath, NOT
// in the Mongo-replicated DB — so on a multi-server (rs0) deployment a region
// server's blob never reaches a peer and, being machine-bound, could not be
// decrypted there anyway. The entropy below is a static application constant
// (a second DPAPI layer, not a secret); the real protection is the machine
// binding. Cred management is super-admin-only (RC-15.13); the canRemoteInstall
// flag that gates operator USE of the push is enforced in RC-15.14.
var REMORA_RI_CRED_FILE = 'remora-remoteinstall.json';
var REMORA_RI_ENTROPY = 'RemoraHQ.RemoteInstall.v1.dpapi.entropy';
// Conservative input charsets — these values are interpolated into a PowerShell
// script, so anything outside the set is rejected before the spawn.
var RI_USERNAME_RE = /^[A-Za-z0-9._\-\\@]{1,256}$/;
var RI_HOST_RE = /^[A-Za-z0-9.\-]{1,255}$/;
var RI_BLOB_RE = /^[A-Za-z0-9+/=]{1,8192}$/;
// RC-15.14 — push execution. Machine Group id form `mesh/<domain>/<seg>`
// (default domain → `mesh//<seg>`); seg is url-safe base64 (+/ as @ $).
var RI_GROUP_RE = /^mesh\/[A-Za-z0-9.\-]*\/[A-Za-z0-9@$_\-]{1,128}$/;
var RI_INSTALL_AGENTID = 4; // MeshService64.exe — signed Windows x86-64 service.
var RI_OPERATION_ID_RE = /^[a-f0-9]{32}$/;
var RI_OPERATION_TTL_MS = 60 * 60 * 1000;
var PERMISSION_REMOTE_INSTALL = 'canRemoteInstall';
// N.1 (#12) — gates the operator "disconnect another user's session" action.
var PERMISSION_MANAGE_SESSIONS = 'canManageDeviceSessions';
// Native /meshagents installer download requires this right on the target
// device group (webserver.js handleMeshAgentRequest: GetMeshRights & 1).
// Remote Install checks effective native rights on the target group.
var MESHRIGHT_EDITMESH = 0x00000001;
var MESHRIGHT_REMOTECONTROL = 0x00000008;
var MESHRIGHT_REMOTEVIEWONLY = 0x00000100;
// Per-actor rate limit on the privileged push (sliding window).
var RI_RUN_MAX = 20;
var RI_RUN_WINDOW_MS = 60 * 1000;
var riRunTimes = Object.create(null);
// Reachability is lighter and UI-driven (ping refresh) — separate bucket so
// it cannot starve the real push budget, but still throttled (RC-15.N).
var RI_REACH_MAX = 30;
var riReachTimes = Object.create(null);
var riPreflightTimes = Object.create(null);

// Native logged-in user protocols; no agent/service-context terminal mapping.
var PROTOCOL_MAP = { 'cmd|user': 8, 'powershell|user': 9, 'bash|user': 8, 'zsh|user': 8 };

module.exports.remoraTerminalBridge = function (parent) {
    var obj = {};
    obj.parent = parent;
    obj.meshServer = parent.parent;

    obj.exports = ['serveraction'];

    obj.server_startup = function () {
        console.log('[remoraTerminalBridge] v' + PLUGIN_VERSION + ' loaded.');
    };

    function reply(session, command, payload) {
        var body = Object.assign({
            action: 'plugin',
            plugin: PLUGIN_SHORT_NAME,
            pluginaction: command.pluginaction,
            tag: command.tag,
            responseid: command.responseid || command.tag,
            result: 'ok'
        }, payload || {});
        try { session.send(body); } catch (e) { /* ignore */ }
    }

    function replyError(session, command, error, meta) {
        try {
            session.send(Object.assign({
                action: 'plugin',
                plugin: PLUGIN_SHORT_NAME,
                pluginaction: command.pluginaction || 'unknown',
                tag: command.tag,
                responseid: command.responseid || command.tag,
                result: 'error',
                error: String(error || 'remora_terminal_bridge_failed')
            }, meta || {}));
        } catch (e) { /* ignore */ }
    }

    function newSessionId() {
        // 16-byte random → 32-char hex. Plenty for a relay correlation token.
        return crypto.randomBytes(16).toString('hex');
    }

    // RC-15.M.2 — derive a user's RemoraHQ role server-side (super_admin handled
    // by callers). Mirrors siteadminToRole() in src/lib/utils/role.ts. auditor is
    // collapsed to viewer (never carries these flags by default; a per-user
    // override wins anyway). Fail-safe default = viewer (least privilege).
    function deriveRemoraRole(user) {
        if (isSuperAdmin(user)) return 'super_admin';
        var sa = (typeof user.siteadmin === 'number') ? user.siteadmin : 0;
        if (sa !== 0) {
            var cleared = (sa & ~SITERIGHT_LOCKED) >>> 0;
            if ((cleared & (SITERIGHT_MANAGEUSERS | SITERIGHT_USERGROUPS)) !== 0) return 'administrator';
        }
        var ws = obj.meshServer && obj.meshServer.webserver;
        var ugs = ws && ws.userGroups;
        if (ugs && user.links) {
            // operator takes priority over viewer when both markers present.
            var isViewer = false;
            for (var lk in user.links) {
                if (lk.indexOf('ugrp/') !== 0) continue;
                var g = ugs[lk];
                if (!g) continue;
                if (g.name === REMORA_MARKER_OPERATOR) return 'operator';
                if (g.name === REMORA_MARKER_VIEWER) isViewer = true;
            }
            if (isViewer) return 'viewer';
        }
        return 'viewer';
    }

    // Remote Install requires an explicit user grant; other flags retain the
    // override ?? roleDefault[role] ?? false resolution.
    // Super-admins pass implicitly. Fail-closed: any missing DB access denies.
    function resolveRemoraFlag(user, flag, cb) {
        if (isSuperAdmin(user)) return cb(true);
        if (!obj.meshServer || !obj.meshServer.db || typeof obj.meshServer.db.Get !== 'function') {
            return cb(false);
        }
        obj.meshServer.db.Get(REMORA_PERMISSIONS_DOC_ID, function (err, docs) {
            var doc0 = (!err && docs && docs.length > 0) ? docs[0] : null;
            var grants = (doc0 && doc0.grants && typeof doc0.grants === 'object') ? doc0.grants : {};
            var mine = grants[user._id] || {};
            if (flag === PERMISSION_REMOTE_INSTALL) return cb(mine[flag] === true);
            if (typeof mine[flag] === 'boolean') return cb(mine[flag]); // explicit override wins
            var roleDefaults = (doc0 && doc0.roleDefaults && typeof doc0.roleDefaults === 'object') ? doc0.roleDefaults : {};
            var rd = roleDefaults[deriveRemoraRole(user)] || {};
            return cb(rd[flag] === true);
        });
    }

    function dispatchAudit(actor, payload) {
        try {
            if (!obj.meshServer || typeof obj.meshServer.DispatchEvent !== 'function') return;
            var targets = ['*', 'server-users'];
            if (actor) targets.push(actor);
            obj.meshServer.DispatchEvent(targets, obj, Object.assign({
                etype: 'terminal-open',
                action: 'plugin.terminal.open'
            }, payload));
        } catch (e) {
            console.log('[remoraTerminalBridge] audit dispatch failed:', e.message);
        }
    }

    // RC-15.13/.14 — audit for Remote Install (cred management + push). Distinct
    // action so compliance can filter these separately from terminal opens.
    function dispatchRiAudit(actor, payload) {
        try {
            if (!obj.meshServer || typeof obj.meshServer.DispatchEvent !== 'function') return;
            var targets = ['*', 'server-users'];
            if (actor) targets.push(actor);
            obj.meshServer.DispatchEvent(targets, obj, Object.assign({
                etype: 'remote-install',
                action: 'plugin.remoteinstall'
            }, payload));
        } catch (e) {
            console.log('[remoraTerminalBridge] RI audit dispatch failed:', e.message);
        }
    }

    // ---- RC-15.13: Remote Install push-account vault --------------------------

    function riCredFilePath() {
        var dp = obj.meshServer && obj.meshServer.datapath;
        if (!dp || typeof dp !== 'string') return null;
        return path.join(dp, REMORA_RI_CRED_FILE);
    }

    function riReadCredMeta() {
        try {
            var p = riCredFilePath();
            if (!p) return null;
            var j = process.platform === 'linux' ? require('./remote-install/linux-vault.cjs').read(p) : JSON.parse(fs.readFileSync(p, 'utf8'));
            return (j && typeof j === 'object') ? j : null;
        } catch (e) { return null; }
    }

    function riWriteCredMeta(meta) {
        var p = riCredFilePath();
        if (!p) throw new Error('no_datapath');
        if (process.platform === 'linux') return require('./remote-install/linux-vault.cjs').write(p, meta);
        fs.writeFileSync(p, JSON.stringify(meta, null, 2), { encoding: 'utf8', mode: 0o600 });
    }

    function riSettingsPath() {
        if (!obj.meshServer || typeof obj.meshServer.datapath !== 'string') throw new Error('no_datapath');
        return path.join(obj.meshServer.datapath, 'remora-remoteinstall-settings.json');
    }

    function riWithSettingsLock(action) {
        var lock = riSettingsPath() + '.lock';
        fs.writeFileSync(lock, '', { flag: 'wx', mode: 0o600 });
        try { return action(lock); }
        finally { try { fs.unlinkSync(lock); } catch (_) {} }
    }

    function riValidDomain(value) {
        return typeof value === 'string' && (value === '' || (value.length <= 253 && !/^[\d.]+$/.test(value) && value.split('.').every(function (label) { return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label); })));
    }

    function riReadSettings() {
        try {
            var settings = JSON.parse(fs.readFileSync(riSettingsPath(), 'utf8'));
            if (!settings || !riValidDomain(settings.defaultDomain)) throw new Error('invalid_settings');
            return settings;
        } catch (error) { if (error.code === 'ENOENT') return { defaultDomain: '' }; throw error; }
    }

    function riResolveHost(value) {
        if (typeof value !== 'string' || !RI_HOST_RE.test(value.trim())) throw new Error('invalid_host');
        var host = value.trim().toLowerCase().replace(/\.$/, '');
        if (!host) throw new Error('invalid_host');
        var domain = riReadSettings().defaultDomain;
        if (host.indexOf('.') < 0 && !/^\d+$/.test(host) && domain) host += '.' + domain;
        if (host.length > 255) throw new Error('invalid_host');
        return host;
    }

    function handleRiSetSettings(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!isSuperAdmin(user)) return replyError(session, command, 'forbidden');
        if (!riValidDomain(command.defaultDomain)) return replyError(session, command, 'invalid_domain');
        try {
            riWithSettingsLock(function (lock) {
                var defaultDomain = command.defaultDomain.toLowerCase();
                if (riReadSettings().defaultDomain !== defaultDomain) {
                    var operations = riReadOperationStates(riOperationFilesInDirectory(true), false, riExpiryClock(lock));
                    riClearExpiredOperations(operations);
                    if (operations.some(function (entry) { return entry.locked || riUnresolved(entry.record); })) return replyError(session, command, 'settings_busy');
                    riWriteOperation(riSettingsPath(), { defaultDomain: defaultDomain });
                }
                dispatchRiAudit(user._id, { msg: 'Remote Install default DNS domain updated', actor: user._id, status: 'success' });
                reply(session, command, { defaultDomain: defaultDomain });
            });
        } catch (error) { replyError(session, command, error.message === 'settings_busy' ? 'settings_busy' : 'settings_unavailable'); }
    }

    // PowerShell -EncodedCommand wants base64 of UTF-16LE.
    function psEncode(script) { return Buffer.from(script, 'utf16le').toString('base64'); }

    // Spawn Windows PowerShell (5.1, always present on the Windows Mesh host and
    // the only runtime guaranteed to ship the DPAPI ProtectedData API). The
    // script is passed via -EncodedCommand so stdin stays free for the secret.
    function runPowerShell(script, stdinText, cb, timeoutMs) {
        var cp = require('child_process');
        var done = false, out = '', err = '', timer = null, ps;
        function finish(e, res) {
            if (done) return; done = true;
            if (timer) clearTimeout(timer);
            cb(e, res);
        }
        try {
            ps = cp.spawn('powershell.exe', [
                '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                '-EncodedCommand', psEncode('[Console]::InputEncoding = New-Object Text.UTF8Encoding($false)\n' + script)
            ], { windowsHide: true });
        } catch (e) { return finish(e); }
        timer = setTimeout(function () { try { ps.kill(); } catch (x) { /* ignore */ } finish(new Error('powershell_timeout')); }, timeoutMs || 30000);
        ps.stdout.on('data', function (d) { if (out.length < 65536) out += d.toString('utf8'); });
        ps.stderr.on('data', function (d) { if (err.length < 4096) err += d.toString('utf8'); });
        ps.on('error', function (e) { finish(e); });
        ps.on('close', function (code) { finish(null, { code: code, stdout: out.trim(), stderr: err.trim() }); });
        try { if (stdinText != null) ps.stdin.write(String(stdinText) + '\n'); ps.stdin.end(); } catch (e) { /* ignore */ }
    }

    // Encrypt: password arrives on stdin, never on the command line.
    function riProtectScript() {
        return [
            "$ErrorActionPreference='Stop'",
            "try {",
            "  Add-Type -AssemblyName System.Security",
            "  $pw = [Console]::In.ReadLine()",
            "  $b = [Text.Encoding]::UTF8.GetBytes($pw)",
            "  $e = [Text.Encoding]::UTF8.GetBytes('" + REMORA_RI_ENTROPY + "')",
            "  $p = [Security.Cryptography.ProtectedData]::Protect($b, $e, [Security.Cryptography.DataProtectionScope]::LocalMachine)",
            "  Write-Output ([Convert]::ToBase64String($p))",
            "} catch { Write-Error $_.Exception.Message; exit 1 }"
        ].join("\n");
    }

    // Decrypt + (optionally) validate against a host. blob/user/host are
    // pre-validated against RI_*_RE before interpolation. Plaintext lives only
    // inside this PowerShell process.
    function riTestScript(blob, username, host) {
        var lines = [
            "$ErrorActionPreference='Stop'",
            "try {",
            "  Add-Type -AssemblyName System.Security",
            "  $enc = [Convert]::FromBase64String('" + blob + "')",
            "  $e = [Text.Encoding]::UTF8.GetBytes('" + REMORA_RI_ENTROPY + "')",
            "  $dec = [Security.Cryptography.ProtectedData]::Unprotect($enc, $e, [Security.Cryptography.DataProtectionScope]::LocalMachine)",
            "  $pw = [Text.Encoding]::UTF8.GetString($dec)",
            "  $sec = ConvertTo-SecureString $pw -AsPlainText -Force",
            "  $pw = $null",
            "  $cred = New-Object System.Management.Automation.PSCredential('" + username + "', $sec)"
        ];
        if (host) {
            lines.push("  $r = Invoke-Command -ComputerName '" + host + "' -Authentication Negotiate -Credential $cred -ScriptBlock { 'ok' } -ErrorAction Stop");
            lines.push("  if ($r -eq 'ok') { Write-Output 'winrm-ok' } else { Write-Output 'winrm-unexpected' }");
        } else {
            lines.push("  if ($cred) { Write-Output 'decrypt-ok' }");
        }
        lines.push("} catch { Write-Error $_.Exception.Message; exit 1 }");
        return lines.join("\n");
    }

    function handleRiAccountStatus(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!isSuperAdmin(user)) return replyError(session, command, 'forbidden');
        var meta = riReadCredMeta(), settings;
        try { settings = riReadSettings(); } catch (_) { return replyError(session, command, 'settings_unavailable'); }
        reply(session, command, {
            lifecycleVersion: 1,
            settingsVersion: 1,
            defaultDomain: settings.defaultDomain,
            credentialStore: process.platform === 'linux' ? 'linux-aes-gcm' : 'windows-dpapi',
            configured: !!(meta && meta.blob),
            username: (meta && meta.username) || null,
            createdBy: (meta && meta.createdBy) || null,
            createdAt: (meta && meta.createdAt) || null,
            lastTestAt: (meta && meta.lastTestAt) || null,
            lastTestResult: (meta && meta.lastTestResult) || null
        });
    }

    function handleRiSetAccount(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!isSuperAdmin(user)) return replyError(session, command, 'forbidden');
        var actor = user._id;
        var username = String(command.username || '');
        var password = String(command.password || '');
        if (!RI_USERNAME_RE.test(username) || password.length === 0 || password.length > 1024 || /[\r\n\0]/.test(password)) {
            return replyError(session, command, 'invalid_input');
        }
        if (!riCredFilePath()) return replyError(session, command, 'no_datapath');
        if (process.platform === 'linux') {
            if (!/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$/.test(username)) return replyError(session, command, 'principal_required');
            try {
                var sealed = require('./remote-install/linux-vault.cjs').seal(obj.meshServer.datapath, username, password);
                riWriteCredMeta(Object.assign(sealed, { username: username, createdBy: actor, createdAt: new Date().toISOString(), lastTestAt: null, lastTestResult: null }));
            } catch (_) { return replyError(session, command, 'protect_failed'); }
            dispatchRiAudit(actor, { msg: 'Remote Install push account configured', actor: actor, status: 'success' });
            return reply(session, command, { configured: true, username: username });
        }
        if (process.platform !== 'win32') return replyError(session, command, 'unsupported_platform');
        runPowerShell(riProtectScript(), password, function (err, res) {
            if (err || !res || res.code !== 0 || !RI_BLOB_RE.test(res.stdout || '')) {
                dispatchRiAudit(actor, { msg: 'Remote Install account set failed', actor: actor, username: username, status: 'error' });
                return replyError(session, command, 'protect_failed');
            }
            try {
                riWriteCredMeta({
                    username: username,
                    blob: res.stdout,
                    createdBy: actor,
                    createdAt: new Date().toISOString(),
                    lastTestAt: null,
                    lastTestResult: null
                });
            } catch (e) {
                return replyError(session, command, 'write_failed');
            }
            dispatchRiAudit(actor, { msg: 'Remote Install push account configured', actor: actor, username: username, status: 'success' });
            reply(session, command, { configured: true, username: username });
        });
    }

    function handleRiTestAccount(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!isSuperAdmin(user)) return replyError(session, command, 'forbidden');
        var actor = user._id;
        var meta = riReadCredMeta();
        if (!meta || !meta.blob) return replyError(session, command, 'not_configured');
        if (!RI_BLOB_RE.test(meta.blob) || !RI_USERNAME_RE.test(meta.username || '')) {
            return replyError(session, command, 'corrupt_cred');
        }
        var host = (command.testHost != null) ? String(command.testHost) : '';
        if (host) { try { host = riResolveHost(host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); } }
        function complete(err, res) {
            var ok = !err && res && res.code === 0 && /^(winrm-ok|decrypt-ok)$/.test(res.stdout || '');
            var result = ok ? (host ? 'winrm-ok' : 'decrypt-ok') : 'failed';
            try {
                meta.lastTestAt = new Date().toISOString();
                meta.lastTestResult = result;
                riWriteCredMeta(meta);
            } catch (e) { /* non-fatal */ }
            dispatchRiAudit(actor, { msg: 'Remote Install account test', actor: actor, username: meta.username, host: host || null, status: ok ? 'success' : 'denied' });
            // NOTE: use `testResult`, NOT `result` — `result` is the protocol
            // envelope field ('ok'|'error') set by reply(); a `result` key in the
            // payload would clobber the 'ok' marker the client checks.
            if (ok) return reply(session, command, { ok: true, testResult: result });
            return replyError(session, command, host ? 'winrm_failed' : 'decrypt_failed');
        }
        if (process.platform === 'linux') {
            if (!host) {
                try { require('./remote-install/linux-vault.cjs').open(obj.meshServer.datapath, meta).fill(0); return complete(null, { code: 0, stdout: 'decrypt-ok' }); }
                catch (_) { return complete(new Error('decrypt_failed')); }
            }
            return riLinuxRun(meta, host, 'probe', null, null, function (err, res) {
                complete(err, res && { code: res.code, stdout: /winrm=True/.test(res.stdout) ? 'winrm-ok' : '' });
            });
        }
        runPowerShell(riTestScript(meta.blob, meta.username, host || null), null, complete);
    }

    function riLinuxRun(meta, host, mode, localExe, operationId, cb, installerSha256) {
        if (!/^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9.-]+$/.test(host) || /^[\d.]+$/.test(host)) return cb(new Error('kerberos_fqdn_required'));
        var password;
        try { password = require('./remote-install/linux-vault.cjs').open(obj.meshServer.datapath, meta); }
        catch (_) { return cb(new Error('decrypt_failed')); }
        var child, done = false, out = '', timer, scratch;
        function kill() { if (child) { try { process.kill(-child.pid, 'SIGKILL'); } catch (_) { try { child.kill('SIGKILL'); } catch (_) { /* already exited */ } } } }
        function finish(err, res) {
            if (done) return; done = true; clearTimeout(timer); password.fill(0);
            if (scratch) { try { fs.rmSync(scratch, { recursive: true, force: true }); } catch (_) {
                if (!err && res && res.code === 0 && /^ri-result:(?!outcome_unknown)[a-z_]+$/m.test(res.stdout || '')) res.stdout += '\nri-cleanup:unknown';
                else err = new Error('cleanup_failed');
            } }
            cb(err, res);
        }
        try {
            scratch = fs.mkdtempSync(path.join(require('os').tmpdir(), 'remora-ri-'));
            fs.chmodSync(scratch, 0o700);
            child = require('child_process').spawn('/usr/bin/ruby', [path.join(__dirname, 'remote-install', 'winrm.rb')], { detached: true, stdio: ['pipe', 'pipe', 'ignore'], env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8', BUNDLE_GEMFILE: '/opt/remorahq-winrm/Gemfile', BUNDLE_PATH: '/opt/remorahq-winrm/vendor/bundle', BUNDLE_DEPLOYMENT: 'true', BUNDLE_FROZEN: 'true' } });
            timer = setTimeout(function () { kill(); finish(new Error('outcome_unknown')); }, mode === 'probe' ? 30000 : 180000);
            child.stdout.on('data', function (data) { if (out.length < 4096) out += data.toString('utf8'); });
            child.on('error', function () { finish(new Error('transport_unavailable')); });
            child.on('close', function (code) { finish(null, { code: code, stdout: out }); });
            child.stdin.on('error', function () { /* close/error reports the result */ });
            var job = { username: meta.username, password: password.toString('utf8'), host: host, mode: mode, localExe: localExe, operationId: operationId, installerSha256: installerSha256, cacheDirectory: scratch, script: mode === 'probe' ? null : fs.readFileSync(path.join(__dirname, 'remote-install', mode === 'diagnostic' ? 'diagnostic.ps1' : 'lifecycle.ps1'), 'utf8') };
            if (mode === 'diagnostic') job.directoryScript = fs.readFileSync(path.join(__dirname, 'remote-install', 'diagnostic-directory.ps1'), 'utf8');
            child.stdin.end(JSON.stringify(job));
        } catch (_) { kill(); finish(new Error('transport_unavailable')); }
    }

    // ---- RC-15.14: Remote Install reachability + push --------------------------

    // canRemoteInstall gate; resolves role-default + override (M.2).
    function hasRemoteInstallPermission(user, cb) {
        resolveRemoraFlag(user, PERMISSION_REMOTE_INSTALL, cb);
    }

    function riRateLimitOk(actor, bucket, max) {
        bucket = bucket || riRunTimes;
        max = max || RI_RUN_MAX;
        var now = Date.now();
        var arr = (bucket[actor] || []).filter(function (t) { return now - t < RI_RUN_WINDOW_MS; });
        if (arr.length >= max) { bucket[actor] = arr; return false; }
        arr.push(now); bucket[actor] = arr; return true;
    }

    // The caller needs group-management or interactive operator access. The
    // separate canRemoteInstall gate still applies; view-only access is denied.
    function hasGroupInstallRight(user, groupId) {
        var ws = obj.meshServer && obj.meshServer.webserver;
        if (!ws || !ws.meshes || !ws.meshes[groupId] || ws.meshes[groupId].mtype !== 2) return false;
        if (isSuperAdmin(user)) return true;
        if (typeof ws.GetMeshRights !== 'function') return false;
        var rights = ws.GetMeshRights(user, groupId);
        return ((rights & MESHRIGHT_EDITMESH) !== 0) || (((rights & MESHRIGHT_REMOTECONTROL) !== 0) && ((rights & MESHRIGHT_REMOTEVIEWONLY) === 0));
    }

    // RC-15.RINST-1 (#14) — does the typed install target already correspond to
    // a registered node? Hostname targets match node.name / node.rname / node.host
    // ignoring any domain suffix; IP targets match node.host / node.ip exactly.
    function riTargetMatchesNode(target, node) {
        var t = String(target || '').toLowerCase().trim();
        if (!t || !node) return false;
        var isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(t);
        var fields = isIp ? [node.host, node.ip] : [node.name, node.rname, node.host];
        var tShort = t.split('.')[0];
        for (var i = 0; i < fields.length; i++) {
            var c = fields[i];
            if (!c) continue;
            var cl = String(c).toLowerCase().trim();
            if (!cl) continue;
            if (cl === t) return true;
            if (!isIp && cl.split('.')[0] === tShort && tShort.length > 0) return true;
        }
        return false;
    }

    // Scan across groups for duplicates. Prefer an authorized match for the
    // advisory; an inaccessible match can only block a new Install.
    function riFindExistingNode(user, target, cb) {
        var db = obj.meshServer && obj.meshServer.db;
        if (!db || typeof db.GetAllType !== 'function') return cb(new Error('db_unavailable'));
        db.GetAllType('node', function (err, nodes) {
            if (err || !Array.isArray(nodes)) return cb(err || new Error('db_scan_failed'));
            var ws = obj.meshServer.webserver, domainId = user._id.split('/')[1] || '', hiddenMatch = false;
            for (var i = 0; i < nodes.length; i++) {
                var n = nodes[i];
                if (!n || n.type !== 'node') continue;
                if (!riTargetMatchesNode(target, n)) continue;
                var sameDomain = typeof n.meshid === 'string' && n.meshid.split('/')[1] === domainId;
                var visible = sameDomain && (isSuperAdmin(user) ||
                    (ws && typeof ws.GetMeshRights === 'function' && ws.GetMeshRights(user, n.meshid) !== 0));
                if (!visible) { hiddenMatch = true; continue; }
                var groupName = (ws && ws.meshes && ws.meshes[n.meshid] && ws.meshes[n.meshid].name) || null;
                return cb(null, { visible: true, groupName: groupName });
            }
            return cb(null, hiddenMatch ? { visible: false } : null);
        });
    }

    // Native removedevices authorizes with GetNodeWithRights + UNINSTALL (32768).
    function riRecordNode(user, host, nodeId, cb) {
        var ws = obj.meshServer && obj.meshServer.webserver;
        var domainId = user._id.split('/')[1] || '';
        if (typeof nodeId !== 'string' || nodeId.split('/').length !== 3 || nodeId.split('/')[0] !== 'node' || nodeId.split('/')[1] !== domainId || !ws || typeof ws.GetNodeWithRights !== 'function') return cb(null);
        var domain = (obj.meshServer.config && obj.meshServer.config.domains && obj.meshServer.config.domains[domainId]) || { id: domainId };
        ws.GetNodeWithRights(domain, user, nodeId, function (node, rights, visible) {
            if (!node || node.type !== 'node' || node._id !== nodeId || !visible || (rights & 32768) === 0 || !ws.meshes || !ws.meshes[node.meshid] || ws.meshes[node.meshid].mtype !== 2 || !riTargetMatchesNode(host, node)) return cb(null);
            cb(node);
        });
    }

    function riRecordCandidates(user, host, cb) {
        var db = obj.meshServer && obj.meshServer.db;
        var ws = obj.meshServer && obj.meshServer.webserver;
        if (!db || typeof db.GetAllType !== 'function' || !ws || typeof ws.GetNodeWithRights !== 'function' || obj.meshServer.multiServer) return cb(null);
        db.GetAllType('node', function (err, nodes) {
            if (err || !Array.isArray(nodes)) return cb(null);
            var matches = nodes.filter(function (node) { return node && riTargetMatchesNode(host, node); });
            // Bound synchronous native callbacks; larger inventories require manual record cleanup.
            if (matches.length > 100) return cb(null);
            var result = [], i = 0;
            function next() {
                if (i >= matches.length) return cb(result);
                riRecordNode(user, host, matches[i++]._id, function (node) {
                    if (node) {
                        var ws = obj.meshServer.webserver;
                        result.push({ nodeId: node._id, name: node.name || '', host: node.host || node.rname || node.ip || '', groupName: ws.meshes && ws.meshes[node.meshid] ? ws.meshes[node.meshid].name : '' });
                    }
                    next();
                });
            }
            next();
        });
    }

    function riRecordSelection(node) {
        return { nodeId: node._id, meshId: node.meshid, name: node.name || '', host: node.host || '', rname: node.rname || '' };
    }

    function riRecordStatus(user, host, record, cb) {
        if (!record.recordSelection || record.actor !== user._id || record.mode !== 'remove' || record.state !== 'completed' || record.outcome !== 'removed') return cb(undefined);
        var selection = record.recordSelection;
        var blocked = { nodeId: selection.nodeId, name: selection.name, state: 'blocked' };
        var db = obj.meshServer && obj.meshServer.db;
        if (!db || typeof db.Get !== 'function' || obj.meshServer.multiServer) return cb(blocked);
        db.Get(selection.nodeId, function (err, nodes) {
        if (err || !Array.isArray(nodes)) return cb(blocked);
        if (nodes.length === 0) return cb({ nodeId: selection.nodeId, name: selection.name, state: 'absent' });
        riRecordNode(user, host, record.recordSelection.nodeId, function (node) {
            if (!node) return cb(blocked);
            var unchanged = JSON.stringify(riRecordSelection(node)) === JSON.stringify(record.recordSelection);
            var ws = obj.meshServer.webserver;
            var server = obj.meshServer;
            var connectivity = typeof server.GetConnectivityState === 'function' ? server.GetConnectivityState(node._id) : null;
            var connected = server.multiServer || typeof server.GetConnectivityState !== 'function' || !ws.wsagents || ws.wsagents[node._id] || (connectivity && (connectivity.connectivity & 1));
            cb({ nodeId: node._id, name: node.name || '', state: unchanged && !connected ? 'ready' : 'blocked' });
        });
        });
    }

    // Build the .msh policy + stream the per-group agent into a temp file.
    // Mirrors webserver.js handleAgentRequest (the native /meshagents path) for
    // the connectivity-critical fields. Optional domain agentcustomization
    // (displayName/serviceName/etc.) is NOT replicated — the agent still connects;
    // branding parity can be added later if needed. cb(err, localExePath).
    function riGenerateInstaller(groupId, installFlags, cb) {
        try {
            var ws = obj.meshServer.webserver;
            if (!ws || !ws.meshes || !obj.meshServer.exeHandler || !obj.meshServer.meshAgentBinaries) return cb(new Error('server_api_unavailable'));
            var mesh = ws.meshes[groupId];
            if (!mesh) return cb(new Error('invalid_group'));

            var parts = groupId.split('/');           // ['mesh', '<domain>', '<seg>']
            var domainId = parts[1] || '';
            var seg = parts[2] || '';
            var domain = (obj.meshServer.config && obj.meshServer.config.domains && obj.meshServer.config.domains[domainId]) || { id: domainId, dns: null };

            var meshidhex = Buffer.from(seg.replace(/@/g, '+').replace(/\$/g, '/'), 'base64').toString('hex').toUpperCase();
            var serveridhex = String(ws.agentCertificateHashHex || '').toUpperCase();
            if (!meshidhex || !serveridhex) return cb(new Error('id_resolve_failed'));

            var args = obj.meshServer.args || {};
            var httpsPort = (args.aliasport == null) ? args.port : args.aliasport;
            if (args.agentport != null) httpsPort = args.agentport;
            if (args.agentaliasport != null) httpsPort = args.agentaliasport;

            var serverName = (typeof ws.getWebServerName === 'function') ? ws.getWebServerName(domain, null) : (obj.meshServer.certificates && obj.meshServer.certificates.CommonName);
            if (!serverName || serverName === 'un-configured') return cb(new Error('servername_unresolved'));
            var xdomain = (domainId === '') ? '' : (domainId + '/');

            var msh = '\r\nMeshName=' + mesh.name + '\r\nMeshType=' + mesh.mtype + '\r\nMeshID=0x' + meshidhex + '\r\nServerID=' + serveridhex + '\r\n';
            if (args.lanonly === true) { msh += 'MeshServer=local\r\n'; }
            else { msh += 'MeshServer=wss://' + serverName + ':' + httpsPort + '/' + xdomain + 'agent.ashx\r\n'; }
            if (installFlags && parseInt(installFlags, 10) === installFlags) { msh += 'InstallFlags=' + parseInt(installFlags, 10) + '\r\n'; }

            var binId = RI_INSTALL_AGENTID;
            var bin = (domain.meshAgentBinaries && domain.meshAgentBinaries[binId]) || obj.meshServer.meshAgentBinaries[binId];
            if (!bin || !bin.path) return cb(new Error('agent_binary_missing'));

            if (/[\r\n]/.test(mesh.name || '')) return cb(new Error('invalid_group'));
            var tmpDir = path.join(obj.meshServer.datapath, 'remora-ri-tmp');
            fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
            var localExe = path.join(tmpDir, 'ra-' + crypto.randomBytes(8).toString('hex') + '.exe');

            var outStream = fs.createWriteStream(localExe, { flags: 'wx', mode: 0o600 });
            var settled = false;
            var timer = setTimeout(function () { if (outStream.destroy) outStream.destroy(); done(new Error('installer_timeout')); }, 30000);
            function done(err) { if (settled) return; settled = true; clearTimeout(timer); if (err) riCleanup(localExe); cb(err, err ? null : localExe); }
            outStream.on('error', function (e) { done(e); });
            outStream.on('close', function () { done(null); });
            try {
                obj.meshServer.exeHandler.streamExeWithMeshPolicy({
                    platform: 'win32', sourceFileName: bin.path, destinationStream: outStream, msh: msh, peinfo: bin.pe
                });
            } catch (e) { done(e); }
        } catch (e) { cb(e); }
    }

    function riCleanup(localExe) { if (localExe) { try { fs.unlinkSync(localExe); } catch (e) { return e.code === 'ENOENT'; } } return true; }

    // Reachability precheck: ICMP + WinRM bind with the stored push cred.
    function riReachabilityScript(blob, username, host) {
        return [
            "$ErrorActionPreference='Stop'",
            "$ping=$false; $winrm=$false",
            "try { $ping = Test-Connection -ComputerName '" + host + "' -Count 1 -Quiet } catch {}",
            "try {",
            "  Add-Type -AssemblyName System.Security",
            "  $enc=[Convert]::FromBase64String('" + blob + "')",
            "  $e=[Text.Encoding]::UTF8.GetBytes('" + REMORA_RI_ENTROPY + "')",
            "  $dec=[Security.Cryptography.ProtectedData]::Unprotect($enc,$e,[Security.Cryptography.DataProtectionScope]::LocalMachine)",
            "  $pw=[Text.Encoding]::UTF8.GetString($dec); $sec=ConvertTo-SecureString $pw -AsPlainText -Force; $pw=$null",
            "  $cred=New-Object System.Management.Automation.PSCredential('" + username + "',$sec)",
            "  $r=Invoke-Command -ComputerName '" + host + "' -Authentication Negotiate -Credential $cred -ScriptBlock { 'ok' } -ErrorAction Stop",
            "  if ($r -eq 'ok') { $winrm=$true }",
            "} catch {}",
            "Write-Output ('ping=' + $ping + ';winrm=' + $winrm)"
        ].join("\n");
    }

    // Push: short static launcher; lifecycle and metadata arrive over stdin.
    function riRunScript() {
        return [
            "$ErrorActionPreference='Stop'",
            "$lifecycleResult=$null; $cleanup='unknown'",
            "try {",
            "  $job = [Console]::In.ReadLine() | ConvertFrom-Json",
            "  Add-Type -AssemblyName System.Security",
            "  $enc=[Convert]::FromBase64String($job.blob)",
            "  $e=[Text.Encoding]::UTF8.GetBytes('" + REMORA_RI_ENTROPY + "')",
            "  $dec=[Security.Cryptography.ProtectedData]::Unprotect($enc,$e,[Security.Cryptography.DataProtectionScope]::LocalMachine)",
            "  $pw=[Text.Encoding]::UTF8.GetString($dec); $sec=ConvertTo-SecureString $pw -AsPlainText -Force; $pw=$null",
            "  $cred=New-Object System.Management.Automation.PSCredential($job.username,$sec)",
            "  $s=New-PSSession -ComputerName $job.host -Authentication Negotiate -Credential $cred -ErrorAction Stop",
            "  try {",
            "    $rt = $null",
            "    $rt = Invoke-Command -Session $s -ScriptBlock { Join-Path $env:TEMP ('ra-' + [guid]::NewGuid().ToString('N') + '.exe') }",
            "    try {",
            "      Copy-Item -ToSession $s -LiteralPath $job.localExe -Destination $rt -Force",
            "      $lines=@(Invoke-Command -Session $s -ScriptBlock ([scriptblock]::Create($job.script)) -ArgumentList $job.mode,$job.operationId,$rt,$job.installerSha256)",
            "      $lifecycleResult=$lines | Where-Object { $_ -match '^ri-result:[a-z_]+$' } | Select-Object -Last 1",
            "      if (-not $lifecycleResult -or $lifecycleResult -eq 'ri-result:outcome_unknown') { $lifecycleResult=$null; throw 'lifecycle unconfirmed' }",
            "      if ($lines -contains 'ri-cleanup:confirmed') { $cleanup='confirmed' }",
            "    } finally { if ($rt) { try { $removed=Invoke-Command -Session $s -ScriptBlock { param($p) Remove-Item -LiteralPath $p -Force -ErrorAction Stop; if (Test-Path -LiteralPath $p) { throw 'cleanup unconfirmed' }; 'ri-temp:removed' } -ArgumentList $rt -ErrorAction Stop; if ($removed -ne 'ri-temp:removed') { $cleanup='unknown' } } catch { $cleanup='unknown' } } }",
            "  } finally { Remove-PSSession $s }",
            "} catch { if ($lifecycleResult) { $cleanup='unknown' } else { Write-Output 'ri-result:outcome_unknown'; exit 1 } }",
            "Write-Output $lifecycleResult; Write-Output ('ri-cleanup:' + $cleanup)"
        ].join("\n");
    }

    function riDiagnosticScript() {
        return [
            "$ErrorActionPreference='Stop'",
            "$result='ri-diagnostic:error:error:unknown'; $cleanup='unknown'; $s=$null; $job=$null; $createdOk=$false",
            "try {",
            "  $job=[Console]::In.ReadLine() | ConvertFrom-Json",
            "  Add-Type -AssemblyName System.Security",
            "  $enc=[Convert]::FromBase64String($job.blob); $e=[Text.Encoding]::UTF8.GetBytes('" + REMORA_RI_ENTROPY + "')",
            "  $dec=[Security.Cryptography.ProtectedData]::Unprotect($enc,$e,[Security.Cryptography.DataProtectionScope]::LocalMachine)",
            "  $pw=[Text.Encoding]::UTF8.GetString($dec); $sec=ConvertTo-SecureString $pw -AsPlainText -Force; $pw=$null",
            "  $cred=New-Object System.Management.Automation.PSCredential($job.username,$sec)",
            "  $s=New-PSSession -ComputerName $job.host -Authentication Negotiate -Credential $cred -ErrorAction Stop",
            "  try {",
            "    $directory=[scriptblock]::Create($job.directoryScript)",
            "    $created=Invoke-Command -Session $s -ScriptBlock $directory -ArgumentList 'create',$job.operationId",
            "    $rt=([string]$created).Replace('ri-directory:','')",
            "    if ($rt -notmatch ('^[A-Za-z]:\\\\[^''\\r\\n]+\\\\RemoraHQ-Diagnostic-' + $job.operationId + '\\\\installer\\.exe$')) { throw 'directory' }",
            "    $createdOk=$true",
            "    Copy-Item -ToSession $s -LiteralPath $job.localExe -Destination $rt -Force",
            "    $result=Invoke-Command -Session $s -ScriptBlock ([scriptblock]::Create($job.script)) -ArgumentList $rt,$job.installerSha256",
            "  } finally {",
            "    try { if ($createdOk) { $removed=Invoke-Command -Session $s -ScriptBlock ([scriptblock]::Create($job.directoryScript)) -ArgumentList 'remove',$job.operationId; if ($removed -eq 'ri-directory:removed') { $cleanup='confirmed' } } } catch {}",
            "    Remove-PSSession $s -ErrorAction Stop",
            "  }",
            "} catch { $result='ri-diagnostic:error:error:unknown' }",
            "Write-Output (([string]$result) + ':' + $cleanup)"
        ].join("\n");
    }

    function handleRiReachability(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!user || !user._id) return replyError(session, command, 'auth_required');
        hasRemoteInstallPermission(user, function (allowed) {
            if (!allowed) {
                dispatchRiAudit(user && user._id, { msg: 'Remote Install reachability denied', actor: user && user._id, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'install_permission_unconfirmed' });
            }
            var host = String(command.host || '');
            var groupId = String(command.groupId || '');
            try { host = riResolveHost(host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); }
            if (!RI_GROUP_RE.test(groupId)) return replyError(session, command, 'invalid_group');
            if (!hasGroupInstallRight(user, groupId)) {
                dispatchRiAudit(user && user._id, { msg: 'Remote Install reachability denied (no rights on group)', actor: user && user._id, host: host, group: groupId, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'group_permission_unconfirmed' });
            }
            if (!riRateLimitOk(user && user._id, riReachTimes, RI_REACH_MAX)) {
                dispatchRiAudit(user && user._id, { msg: 'Remote Install reachability rate-limited', actor: user && user._id, host: host, status: 'denied' });
                return replyError(session, command, 'rate_limited');
            }
            var meta = riReadCredMeta();
            if (!meta || !meta.blob || !RI_BLOB_RE.test(meta.blob) || !RI_USERNAME_RE.test(meta.username || '')) {
                return replyError(session, command, 'not_configured');
            }
            function complete(err, res) {
                if (err || !res) return replyError(session, command, 'reachability_failed');
                var out = res.stdout || '';
                var ping = /ping=True/i.test(out);
                var winrm = /winrm=True/i.test(out);
                // RC-15.RINST-1 (#14) — advisory only: warn the operator a node is
                // already registered for this host before they spend a TOTP. A
                // scan error here is non-fatal (the run path hard-blocks anyway).
                riFindExistingNode(user, host, function (scanErr, match) {
                    var existing = !!(!scanErr && match && match.visible);
                    riRecordCandidates(user, host, function (candidates) { reply(session, command, {
                        lifecycleVersion: 1,
                        resolvedHost: host,
                        pingChecked: process.platform !== 'linux',
                        reachable: ping, winrm: winrm,
                        existing: existing,
                        existingVisible: existing || undefined,
                        existingGroup: existing ? match.groupName || undefined : undefined,
                        recordRemovalVersion: candidates ? 1 : undefined,
                        recordCandidates: candidates || undefined
                    }); });
                });
            }
            if (process.platform === 'linux') return riLinuxRun(meta, host, 'probe', null, null, complete);
            runPowerShell(riReachabilityScript(meta.blob, meta.username, host), null, complete);
        });
    }

    var riDiagnosticActive = 0;
    function handleRiDiagnostic(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!user || typeof user._id !== 'string' || !user._id) return replyError(session, command, 'auth_required');
        hasRemoteInstallPermission(user, function (allowed) {
            if (!allowed) {
                dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic denied', actor: user._id, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'install_permission_unconfirmed' });
            }
            var host = String(command.host || ''), groupId = String(command.groupId || '');
            try { host = riResolveHost(host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); }
            if (!RI_GROUP_RE.test(groupId)) return replyError(session, command, 'invalid_group');
            if (!hasGroupInstallRight(user, groupId)) {
                dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic denied', actor: user._id, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'group_permission_unconfirmed' });
            }
            if (!riRateLimitOk(user._id, riReachTimes, RI_REACH_MAX)) { dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic rate-limited', actor: user._id, status: 'denied' }); return replyError(session, command, 'rate_limited'); }
            if (riDiagnosticActive >= 4) return replyError(session, command, 'too_many_operations');
            var meta = riReadCredMeta();
            if (!meta || !meta.blob || !RI_BLOB_RE.test(meta.blob) || !RI_USERNAME_RE.test(meta.username || '')) return replyError(session, command, 'not_configured');
            if (process.platform !== 'win32' && process.platform !== 'linux') return replyError(session, command, 'unsupported_platform');
            if (process.platform === 'linux' && (!host.includes('.') || /^[\d.]+$/.test(host))) return replyError(session, command, 'kerberos_fqdn_required');
            riDiagnosticActive++;
            dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic started', actor: user._id, status: 'started' });
            var operationId = crypto.randomBytes(16).toString('hex');
            riGenerateInstaller(groupId, 0, function (err, localExe) {
                if (err || !localExe) { riDiagnosticActive--; dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic unknown', actor: user._id, status: 'unknown' }); return replyError(session, command, 'diagnostic_inconclusive'); }
                var sha, script, directoryScript;
                try {
                    sha = crypto.createHash('sha256').update(fs.readFileSync(localExe)).digest('hex');
                    script = fs.readFileSync(path.join(__dirname, 'remote-install', 'diagnostic.ps1'), 'utf8');
                    directoryScript = fs.readFileSync(path.join(__dirname, 'remote-install', 'diagnostic-directory.ps1'), 'utf8');
                } catch (_) { try { fs.unlinkSync(localExe); } catch (_) {} riDiagnosticActive--; dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic unknown', actor: user._id, status: 'unknown' }); return replyError(session, command, 'diagnostic_inconclusive'); }
                function complete(runErr, res) {
                    var serverClean = true;
                    try { fs.unlinkSync(localExe); } catch (e) { if (e.code !== 'ENOENT') serverClean = false; }
                    riDiagnosticActive--;
                    var match = !runErr && res && res.code === 0 && /^ri-diagnostic:(match|mismatch|error):(valid|not_signed|not_trusted|hash_mismatch|unknown_error|other|error):(present|absent|unknown):(confirmed|unknown)\s*$/.exec((res.stdout || '').trim());
                    if (!match || !serverClean) { dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic unknown', actor: user._id, status: 'unknown' }); return replyError(session, command, 'diagnostic_inconclusive'); }
                    dispatchRiAudit(user._id, { msg: 'Remote Install diagnostic completed', actor: user._id, status: match[4] === 'confirmed' ? 'success' : 'unknown' });
                    reply(session, command, { hash: match[1], signature: match[2], signer: match[3], cleanup: match[4] });
                }
                if (process.platform === 'linux') return riLinuxRun(meta, host, 'diagnostic', localExe, operationId, complete, sha);
                runPowerShell(riDiagnosticScript(), JSON.stringify({ blob: meta.blob, username: meta.username, host: host, localExe: localExe, operationId: operationId, installerSha256: sha, script: script, directoryScript: directoryScript }), complete, 180000);
            });
        });
    }

    var riActive = Object.create(null);
    function riOperationDirectory() { return path.join(obj.meshServer.datapath, 'remora-ri-operations'); }
    function riOperationPath(host, createDirectory) {
        var directory = riOperationDirectory();
        if (createDirectory) fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
        return path.join(directory, crypto.createHash('sha256').update(host.toLowerCase().replace(/\.$/, '')).digest('hex') + '.json');
    }
    function riWriteOperation(file, record) {
        var temporary = file + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
        try {
            fs.writeFileSync(temporary, JSON.stringify(record), { flag: 'wx', mode: 0o600 });
            fs.renameSync(temporary, file);
        } finally { try { fs.unlinkSync(temporary); } catch (_) { /* renamed */ } }
    }

    function riOperationFiles(host, createDirectory) {
        var files = [riOperationPath(host, createDirectory)];
        if (!/^[\d.]+$/.test(host) && host.indexOf('.') >= 0) files.push(riOperationPath(host.split('.')[0]));
        return files;
    }

    function riReadOperation(file) {
        var record;
        try { record = JSON.parse(fs.readFileSync(file, 'utf8')); }
        catch (error) { if (error.code === 'ENOENT') return null; throw error; }
        if (!record || ['running', 'unknown', 'completed', 'failed'].indexOf(record.state) < 0 ||
            typeof record.groupId !== 'string' || !RI_GROUP_RE.test(record.groupId) ||
            typeof record.operationId !== 'string' || !RI_OPERATION_ID_RE.test(record.operationId) ||
            ['install', 'reinstall', 'remove'].indexOf(record.mode) < 0 ||
            (record.state === 'completed' && record.outcome !== 'installer_completed' && record.outcome !== 'removed') ||
            (record.state === 'failed' && (typeof record.outcome !== 'string' || !/^[a-z_]+$/.test(record.outcome)))) throw new Error('invalid_operation_status');
        return record;
    }

    function riOperationFilesInDirectory(checkUnexpectedLocks) {
        var directory = riOperationDirectory(), entries;
        try { entries = fs.readdirSync(directory); }
        catch (error) { if (error.code === 'ENOENT') return []; throw error; }
        if (checkUnexpectedLocks && entries.some(function (entry) { return entry.endsWith('.lock') && !/^[a-f0-9]{64}\.json\.lock$/.test(entry); })) throw new Error('settings_busy');
        return Array.from(new Set(entries.filter(function (entry) { return /^[a-f0-9]{64}\.json(?:\.lock)?$/.test(entry); }).map(function (entry) {
            return path.join(directory, entry.replace(/\.lock$/, ''));
        })));
    }

    function riOperationStat(file) {
        try {
            var stat = fs.lstatSync(file);
            if (!stat.isFile()) throw new Error('invalid_operation_status');
            return stat;
        } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    }

    function riUnresolved(record) { return record && (record.state === 'running' || record.state === 'unknown'); }
    function riLocallyRunning(file, record) { return riActive[file] && riActive[file] === record.claimId; }
    function riExpiryClock(settingsLock) {
        // Compare file times against a new file on the same datapath before deleting anything.
        var stat = riOperationStat(settingsLock);
        return stat && Number.isFinite(stat.mtimeMs) ? stat.mtimeMs : NaN;
    }

    function riReadOperationStates(files, includeRelated, now = Date.now()) {
        var active = new Set(Object.values(riActive));
        function old(stat) { return stat && Number.isFinite(now) && Number.isFinite(stat.mtimeMs) && stat.mtimeMs > 0 && now - stat.mtimeMs > RI_OPERATION_TTL_MS; }
        function read(file) {
            var record = riReadOperation(file), lock = riOperationStat(file + '.lock'), owner;
            if (lock) {
                try { owner = fs.readFileSync(file + '.lock', 'utf8'); }
                catch (error) { if (error.code !== 'ENOENT') throw error; lock = null; }
            }
            var recordOld = !!(riUnresolved(record) && !riLocallyRunning(file, record) && old(riOperationStat(file)));
            var lockOld = !!(lock && RI_OPERATION_ID_RE.test(owner) && !active.has(owner) && old(lock));
            return { file: file, record: record, locked: !!lock, owner: owner, recordOld: recordOld, lockOld: lockOld };
        }
        var entries = files.map(read), related = entries;
        // A short-name lock can belong to a record under a different full name.
        if (includeRelated && entries.some(function (entry) { return entry.recordOld || entry.lockOld; })) {
            related = entries.concat(riOperationFilesInDirectory().filter(function (file) { return files.indexOf(file) < 0; }).map(read));
        }
        var freshOwners = new Set();
        related.forEach(function (entry) {
            if (riUnresolved(entry.record) && !entry.recordOld) freshOwners.add(entry.record.claimId || entry.record.operationId);
            if (entry.locked && !entry.lockOld && entry.owner) freshOwners.add(entry.owner);
        });
        return entries.map(function (entry) {
            var expiredRecord = entry.recordOld && (!entry.locked || entry.lockOld) && !freshOwners.has(entry.record.claimId || entry.record.operationId);
            var expiredLock = entry.lockOld && (!riUnresolved(entry.record) || entry.recordOld) && !freshOwners.has(entry.owner);
            return { file: entry.file, record: expiredRecord ? null : entry.record, locked: entry.locked && !expiredLock, expiredRecord: expiredRecord, expiredLock: expiredLock };
        });
    }

    // Call only under the settings mutex shared by admission and completion.
    function riClearExpiredOperations(entries) {
        entries.forEach(function (entry) {
            if (entry.expiredRecord) fs.unlinkSync(entry.file);
            if (entry.expiredLock) fs.unlinkSync(entry.file + '.lock');
        });
    }

    function riLegacyTargetUnresolved(host, settingsClock) {
        if (host.indexOf('.') >= 0 || /^\d+$/.test(host) || riReadSettings().defaultDomain) return false;
        var operations = riReadOperationStates(riOperationFilesInDirectory(), false, settingsClock);
        if (settingsClock !== undefined) riClearExpiredOperations(operations);
        return operations.some(function (entry) { return riUnresolved(entry.record) && !entry.record.host; });
    }

    function handleRiPreflight(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!user || typeof user._id !== 'string' || !user._id) return replyError(session, command, 'auth_required');
        hasRemoteInstallPermission(user, function (allowed) {
            var groupId = command.groupId, host;
            if (!allowed) return replyError(session, command, 'install_permission_unconfirmed');
            if (typeof groupId !== 'string' || !RI_GROUP_RE.test(groupId)) return replyError(session, command, 'invalid_group');
            if (!hasGroupInstallRight(user, groupId)) return replyError(session, command, 'group_permission_unconfirmed');
            if (!riRateLimitOk(user._id, riPreflightTimes, 90)) return replyError(session, command, 'rate_limited');
            try { host = riResolveHost(command.host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); }
            if (process.platform !== 'win32' && process.platform !== 'linux') return replyError(session, command, 'unsupported_platform');
            if (process.platform === 'linux' && (!host.includes('.') || /^[\d.]+$/.test(host))) return replyError(session, command, 'kerberos_fqdn_required');
            var meta = riReadCredMeta();
            if (!meta || !meta.blob || !RI_BLOB_RE.test(meta.blob) || !RI_USERNAME_RE.test(meta.username || '')) return replyError(session, command, 'not_configured');

            // Advisory only. Run repeats authorization and acquires the target locks before recording intent.
            try {
                if (riLegacyTargetUnresolved(host)) return replyError(session, command, 'legacy_target_unresolved');
                var operations = riReadOperationStates(riOperationFiles(host), true);
                var candidates = operations.filter(function (entry) { return entry.record; });
                var unresolvedCandidates = candidates.filter(function (candidate) { return riUnresolved(candidate.record); });
                if (unresolvedCandidates.length) {
                    if (unresolvedCandidates.some(function (candidate) { return candidate.record.groupId !== groupId; })) return replyError(session, command, 'target_busy_or_unknown');
                    if (candidates.filter(function (candidate) { return candidate.record.groupId === groupId; }).length > 1) return replyError(session, command, 'operation_status_unavailable');
                    var unresolved = unresolvedCandidates[0];
                    return replyError(session, command, unresolved.record.state === 'running' && riLocallyRunning(unresolved.file, unresolved.record) ? 'operation_in_progress' : 'outcome_unknown');
                }
                if (operations.some(function (entry) { return entry.locked; })) return replyError(session, command, 'target_busy_or_unknown');
            } catch (_) { return replyError(session, command, 'operation_status_unavailable'); }

            riFindExistingNode(user, host, function (err, match) {
                if (err) return replyError(session, command, 'dup_check_failed');
                reply(session, command, { preflightVersion: 1, resolvedHost: host, existing: !!(match && match.visible) });
            });
        });
    }

    function handleRiOperationStatus(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!user || !user._id) return replyError(session, command, 'auth_required');
        hasRemoteInstallPermission(user, function (allowed) {
            var host = String(command.host || ''), groupId = String(command.groupId || ''), operationId = command.operationId;
            if (!allowed) return replyError(session, command, 'permission_denied', { permissionReason: 'install_permission_unconfirmed' });
            if (!RI_GROUP_RE.test(groupId) || !hasGroupInstallRight(user, groupId)) return replyError(session, command, 'permission_denied', { permissionReason: 'group_permission_unconfirmed' });
            try { host = riResolveHost(host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); }
            if (!riRateLimitOk(user._id, riReachTimes, 90)) return replyError(session, command, 'rate_limited');
            try {
                if (operationId !== undefined && (typeof operationId !== 'string' || !RI_OPERATION_ID_RE.test(operationId))) return replyError(session, command, 'invalid_input');
                var candidates = riReadOperationStates(riOperationFiles(host), true).filter(function (entry) {
                    return entry.record && entry.record.groupId === groupId && (operationId === undefined || entry.record.operationId === operationId);
                });
                if (candidates.length > 1 && (operationId !== undefined || candidates.some(function (candidate) { return riUnresolved(candidate.record); }))) throw new Error('ambiguous_status');
                if (!candidates.length) return replyError(session, command, 'operation_status_unavailable');
                var file = candidates[0].file, record = candidates[0].record;
                if (record.state === 'running' && !riLocallyRunning(file, record)) record.state = 'unknown';
                riRecordStatus(user, host, record, function (recordRemoval) {
                    reply(session, command, { host: record.host || host, state: record.state, outcome: record.outcome, mode: record.mode, operationId: record.operationId, cleanup: record.cleanup, recordRemoval: recordRemoval });
                });
            } catch (_) { replyError(session, command, 'operation_status_unavailable'); }
        });
    }

    function handleRiRun(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        if (!user || typeof user._id !== 'string' || !user._id) return replyError(session, command, 'auth_required');
        hasRemoteInstallPermission(user, function (allowed) {
            var actor = user && user._id;
            if (!allowed) {
                dispatchRiAudit(actor, { msg: 'Remote Install push denied (missing canRemoteInstall)', actor: actor, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'install_permission_unconfirmed' });
            }
            var host = String(command.host || '');
            var groupId = String(command.groupId || '');
            var mode = command.mode == null ? 'install' : command.mode;
            if (['install', 'reinstall', 'remove'].indexOf(mode) === -1) return replyError(session, command, 'invalid_mode');
            var installFlags = (typeof command.installFlags === 'number') ? command.installFlags : 0;
            try { host = riResolveHost(host); } catch (error) { return replyError(session, command, error.message === 'invalid_host' ? 'invalid_host' : 'settings_unavailable'); }
            if (!RI_GROUP_RE.test(groupId)) return replyError(session, command, 'invalid_group');
            if (!Number.isInteger(installFlags) || installFlags < 0 || installFlags > 3) return replyError(session, command, 'invalid_input');
            if (mode !== 'install' && command.confirmedHost !== command.host) return replyError(session, command, 'confirmation_required');
            if (command.removeNodeId != null && mode !== 'remove') return replyError(session, command, 'invalid_input');

            // Per-mesh authz: caller must hold install rights on the target group
            // (cross-mesh priv-esc guard — the "visible groups only" rule was
            // client-side only before RC-15.N).
            if (!hasGroupInstallRight(user, groupId)) {
                dispatchRiAudit(actor, { msg: 'Remote Install push denied (no rights on group)', actor: actor, host: host, group: groupId, status: 'denied' });
                return replyError(session, command, 'permission_denied', { permissionReason: 'group_permission_unconfirmed' });
            }

            if (!riRateLimitOk(actor)) {
                dispatchRiAudit(actor, { msg: 'Remote Install push rate-limited', actor: actor, host: host, status: 'denied' });
                return replyError(session, command, 'rate_limited');
            }
            // shortcut: process-local worker cap; target locks also coordinate independent servers.
            if (Object.keys(riActive).length >= 4) return replyError(session, command, 'too_many_operations');
            var meta = riReadCredMeta();
            if (!meta || !meta.blob || !RI_BLOB_RE.test(meta.blob) || !RI_USERNAME_RE.test(meta.username || '')) {
                return replyError(session, command, 'not_configured');
            }

            if (process.platform !== 'win32' && process.platform !== 'linux') return replyError(session, command, 'unsupported_platform');
            if (process.platform === 'linux' && (!host.includes('.') || /^[\d.]+$/.test(host))) return replyError(session, command, 'kerberos_fqdn_required');
            var selection;
            if (command.removeNodeId != null) {
                return riRecordNode(user, host, command.removeNodeId, function (node) {
                    if (!node) return replyError(session, command, 'record_removal_denied');
                    selection = riRecordSelection(node);
                    start();
                });
            }
            start();
            function start() {
            var operationId = command.operationId == null ? crypto.randomBytes(16).toString('hex') : command.operationId;
            if (typeof operationId !== 'string' || !RI_OPERATION_ID_RE.test(operationId)) return replyError(session, command, 'invalid_input');
            var claimId = crypto.randomBytes(16).toString('hex'), operationFile, record, lockFiles = [], settingsLock, settingsLocked = false;
            try {
                settingsLock = riSettingsPath() + '.lock';
                fs.writeFileSync(settingsLock, '', { flag: 'wx', mode: 0o600 }); settingsLocked = true;
                if (riResolveHost(command.host) !== host) throw new Error('target_changed');
                var settingsClock = riExpiryClock(settingsLock);
                if (riLegacyTargetUnresolved(host, settingsClock)) return replyError(session, command, 'legacy_target_unresolved');
                var operationFiles = riOperationFiles(host, true);
                operationFile = operationFiles[0];
                var operations = riReadOperationStates(operationFiles, true, settingsClock);
                riClearExpiredOperations(operations);
                if (operations.some(function (entry) { return entry.locked || riUnresolved(entry.record); })) throw new Error('unresolved_operation');
                // The short-name sidecar also covers unresolved records created before DNS settings.
                operationFiles.forEach(function (file) {
                    fs.writeFileSync(file + '.lock', claimId, { flag: 'wx', mode: 0o600 }); lockFiles.push(file + '.lock');
                });
                var previous = operations[0].record;
                if (previous) {
                    if (previous.operationId === operationId) {
                        if (previous.groupId !== groupId) throw new Error('unresolved_operation');
                        lockFiles.forEach(function (file) { fs.unlinkSync(file); }); lockFiles = [];
                        if (previous.mode !== mode || previous.actor !== actor || (previous.recordSelection && previous.recordSelection.nodeId) !== (selection && selection.nodeId)) return replyError(session, command, 'invalid_input');
                        if (previous.state === 'failed') return replyError(session, command, previous.outcome);
                        return reply(session, command, { ok: true, host: host, group: groupId, operationId: operationId, mode: mode, outcome: previous.outcome, cleanup: previous.cleanup });
                    }
                }
                record = { host: host, operationId: operationId, claimId: claimId, actor: actor, groupId: groupId, mode: mode, state: 'running', outcome: null };
                if (selection) record.recordSelection = selection;
                riWriteOperation(operationFile, record);
                riActive[operationFile] = claimId;
            } catch (_) {
                lockFiles.forEach(function (file) { try { fs.unlinkSync(file); } catch (_) {} });
                return replyError(session, command, 'target_busy_or_unknown');
            } finally { if (settingsLocked) { try { fs.unlinkSync(settingsLock); } catch (_) {} } }

            // A peer may have retired this intent during asynchronous work. Admission,
            // process launch and completion all check the same claim under the mutex.
            function withIntent(action, lost) {
                var retries = 50;
                function attempt() {
                    if (!riLocallyRunning(operationFile, record)) return;
                    var acquired = false;
                    try {
                        riWithSettingsLock(function () {
                            acquired = true;
                            var current = riReadOperation(operationFile);
                            if (!current || current.claimId !== claimId || !lockFiles.every(function (file) { return fs.readFileSync(file, 'utf8') === claimId; })) throw new Error('lost_operation');
                            action();
                        });
                    } catch (error) {
                        if (!acquired && error.code === 'EEXIST' && retries-- > 0) setTimeout(attempt, 100);
                        else lost();
                    }
                }
                attempt();
            }

            function finish(outcome, error, cleanup) {
                withIntent(function () {
                    record.state = outcome === 'outcome_unknown' ? 'unknown' : (error ? 'failed' : 'completed');
                    record.outcome = outcome;
                    if (cleanup) record.cleanup = cleanup;
                    riWriteOperation(operationFile, record);
                    if (record.state !== 'unknown') lockFiles.forEach(function (file) { fs.unlinkSync(file); });
                    report(outcome, error);
                }, function () { report('outcome_unknown', true); });
            }

            function report(outcome, error) {
                if (!riLocallyRunning(operationFile, record)) return;
                delete riActive[operationFile];
                dispatchRiAudit(actor, { msg: 'Remote Install ' + mode + ': ' + outcome, actor: actor, host: host, group: groupId, operationId: operationId, mode: mode, cleanup: record.cleanup, status: outcome === 'outcome_unknown' ? 'unknown' : (error ? 'error' : 'success') });
                if (error) return replyError(session, command, outcome, { operationId: operationId });
                reply(session, command, { ok: true, host: host, group: groupId, operationId: operationId, mode: mode, outcome: outcome, cleanup: record.cleanup });
            }

            dispatchRiAudit(actor, { msg: 'Remote Install ' + mode + ' started', actor: actor, host: host, group: groupId, mode: mode, operationId: operationId, status: 'started' });

            // RC-15.RINST-1 (#14) — block a redundant push if an agent is already
            // registered for this host (possibly in a group the operator cannot
            // see). Fail-closed: if the scan cannot complete, refuse rather than
            // risk a duplicate install.
            if (mode !== 'install') return proceedInstall();
            riFindExistingNode(user, host, function (scanErr, match) {
                if (scanErr || (match && !match.visible)) {
                    dispatchRiAudit(actor, { msg: 'Remote Install dup-check failed', actor: actor, host: host, group: groupId, status: 'error' });
                    return finish('dup_check_failed', true);
                }
                if (match) {
                    dispatchRiAudit(actor, { msg: 'Remote Install push blocked (agent already present)', actor: actor, host: host, group: groupId, status: 'blocked', existingVisible: true });
                    return finish('agent_exists', true);
                }
                proceedInstall();
            });

            function proceedInstall() {
            function generated(genErr, localExe) {
                if (genErr || !localExe) return finish('installer_gen_failed', true);
                var installerSha256;
                try { installerSha256 = crypto.createHash('sha256').update(fs.readFileSync(localExe)).digest('hex'); }
                catch (_) { riCleanup(localExe); return finish('installer_gen_failed', true); }
                function complete(err, res) {
                    var serverClean = riCleanup(localExe);
                    var m = res && /ri-result:([a-z_]+)/.exec(res.stdout || '');
                    var outcome = !err && res && res.code === 0 && m ? m[1] : 'outcome_unknown';
                    if (outcome === 'operation_already_seen') outcome = 'target_busy_or_unknown';
                    var known = ['installer_completed', 'removed', 'agent_exists', 'agent_not_found', 'agent_binary_missing', 'agent_unverified', 'agent_ambiguous', 'admin_required', 'unsafe_target_state', 'target_busy_or_unknown', 'installer_missing', 'installer_unverified', 'removal_unconfirmed', 'install_failed'];
                    if (known.indexOf(outcome) < 0) outcome = 'outcome_unknown';
                    var cleanup = serverClean && res && /^ri-cleanup:confirmed\r?$/m.test(res.stdout || '') && !/^ri-cleanup:unknown\r?$/m.test(res.stdout || '') ? 'confirmed' : 'unknown';
                    finish(outcome, outcome !== 'installer_completed' && outcome !== 'removed', cleanup);
                }
                withIntent(function () {
                    if (process.platform === 'linux') return riLinuxRun(meta, host, mode, localExe, operationId, complete, installerSha256);
                    try { runPowerShell(riRunScript(), JSON.stringify({ blob: meta.blob, username: meta.username, host: host, localExe: localExe, mode: mode, operationId: operationId, installerSha256: installerSha256, script: fs.readFileSync(path.join(__dirname, 'remote-install', 'lifecycle.ps1'), 'utf8') }), complete, 180000); }
                    catch (_) { complete(new Error('transport_unavailable')); }
                }, function () { riCleanup(localExe); report('outcome_unknown', true); });
            }
            riGenerateInstaller(groupId, installFlags, generated);
            } // proceedInstall
            } // start
        });
    }

    // N.1 (#12) part-2 — disconnect another user's live session on a node.
    // Gated by the RemoraHQ flag canManageDeviceSessions (super-admin implicit,
    // grantable to e.g. department heads). The agent itself only force-closes
    // ANOTHER user's tunnel when rights == 0xFFFFFFFF (meshcore endtunnel), so a
    // raw operator cannot bypass this — only this handler, AFTER verifying the
    // flag, sends the elevated rights that authorise the disconnect.
    function handleEndDeviceSession(command, dbGet, session) {
        var user = dbGet && dbGet.user;
        var actor = user ? user._id : null;
        if (!actor) return replyError(session, command, 'auth_required');

        var nodeId = String(command.nodeId || '');
        var protocol = String(command.protocol || '');
        var xuserid = String(command.xuserid || '');
        if (!nodeId || nodeId.indexOf('node//') !== 0) return replyError(session, command, 'invalid_nodeId');
        if (['kvm', 'terminal', 'files'].indexOf(protocol) === -1) return replyError(session, command, 'invalid_protocol');
        if (!xuserid || xuserid.indexOf('user/') !== 0) return replyError(session, command, 'invalid_target');

        resolveRemoraFlag(user, PERMISSION_MANAGE_SESSIONS, function (allowed) {
            if (!allowed) {
                dispatchAudit(actor, { msg: 'Disconnect session denied: missing canManageDeviceSessions', nodeid: nodeId, target: xuserid, protocol: protocol, actor: actor, status: 'denied' });
                return replyError(session, command, 'permission_denied');
            }
            var web = obj.meshServer && obj.meshServer.webserver;
            if (!web || typeof web.GetNodeWithRights !== 'function' || !web.wsagents) {
                return replyError(session, command, 'server_api_unavailable');
            }
            // RBAC defense-in-depth: the caller must be able to SEE the target
            // node. The flag does not grant cross-group reach (discipline of #14).
            var domainid = actor.split('/')[1] || '';
            var domain = (obj.meshServer.config && obj.meshServer.config.domains &&
                (obj.meshServer.config.domains[domainid] || obj.meshServer.config.domains[''])) || { id: domainid };
            web.GetNodeWithRights(domain, user, nodeId, function (node, rights, visible) {
                if (node == null || !visible) {
                    dispatchAudit(actor, { msg: 'Disconnect session denied: node not visible', nodeid: nodeId, target: xuserid, actor: actor, status: 'denied' });
                    return replyError(session, command, 'permission_denied');
                }
                var agent = web.wsagents[nodeId];
                if (!agent || typeof agent.send !== 'function') {
                    return replyError(session, command, 'agent_offline');
                }
                try {
                    // Mirrors the native endtunnel command (meshcore switch
                    // action='msg' -> type='endtunnel'); nodeid is implied by the
                    // agent connection. rights=0xFFFFFFFF authorises closing
                    // another user's tunnel — justified by the flag check above.
                    agent.send(JSON.stringify({
                        action: 'msg', type: 'endtunnel',
                        xuserid: xuserid, protocol: protocol, guestname: null,
                        userid: actor, rights: 0xFFFFFFFF
                    }));
                } catch (e) {
                    return replyError(session, command, 'route_failed');
                }
                dispatchAudit(actor, { msg: 'Disconnected device session', nodeid: nodeId, target: xuserid, protocol: protocol, actor: actor, status: 'success' });
                return reply(session, command, { ok: true });
            });
        });
    }

    obj.serveraction = function (command, dbGet, ws) {
        var session = dbGet || ws;
        if (!session || typeof session.send !== 'function') return;

        var action = String(command.pluginaction || '');
        if (action === 'endDeviceSession') return handleEndDeviceSession(command, dbGet, session);
        // RC-15.13 — Remote Install cred-vault actions (super-admin-only, gated
        // inside each handler). Kept ahead of the terminal 'open' path so the
        // existing flow below is untouched.
        if (action === 'remoteInstall.accountStatus') return handleRiAccountStatus(command, dbGet, session);
        if (action === 'remoteInstall.setSettings') return handleRiSetSettings(command, dbGet, session);
        if (action === 'remoteInstall.setAccount') return handleRiSetAccount(command, dbGet, session);
        if (action === 'remoteInstall.testAccount') return handleRiTestAccount(command, dbGet, session);
        if (action === 'remoteInstall.reachability') return handleRiReachability(command, dbGet, session);
        if (action === 'remoteInstall.preflight') return handleRiPreflight(command, dbGet, session);
        if (action === 'remoteInstall.diagnostic') return handleRiDiagnostic(command, dbGet, session);
        if (action === 'remoteInstall.run') return handleRiRun(command, dbGet, session);
        if (action === 'remoteInstall.status') return handleRiOperationStatus(command, dbGet, session);
        if (action === 'openAdmin') { delete command.password; return replyError(session, command, 'terminal_admin_unavailable'); }
        if (action !== 'open') return replyError(session, command, 'unknown_pluginaction');

        var nodeId = (command.nodeId != null) ? String(command.nodeId) : '';
        var shell = String(command.shell || '');
        var context = command.context === undefined ? 'user' : command.context;
        if (context !== 'user' || ['password', 'totpToken', 'requirePassword', 'remoraOperator', 'protocol'].some(function (key) { return Object.prototype.hasOwnProperty.call(command, key); })) {
            dispatchAudit(null, { msg: 'Disabled terminal mode rejected', status: 'denied' });
            return replyError(session, command, 'terminal_mode_disabled');
        }

        if (!nodeId || nodeId.indexOf('node//') !== 0) {
            return replyError(session, command, 'invalid_nodeId');
        }
        if (ALLOWED_SHELLS.indexOf(shell) === -1) {
            return replyError(session, command, 'invalid_shell');
        }
        var protocol = PROTOCOL_MAP[shell + '|' + context];
        if (typeof protocol !== 'number') {
            return replyError(session, command, 'unsupported_shell_context');
        }

        // Resolve the calling user — meshuser session attaches it as `dbGet.user`.
        var user = dbGet && dbGet.user;
        var actor = user ? user._id : null;
        if (!actor) {
            return replyError(session, command, 'auth_required');
        }
        // Mesh agent-side rauth cookie. Mesh's relay handler validates the
        // browser-issued `?rauth=<cookie>` query via
        //   meshServer.decodeCookie(rauth, loginCookieEncryptionKey, 240)
        // and accepts the agent side if `rcookie.ruserid` is set. The 240
        // means the cookie expires in 4 hours, same as Mesh native.
        var rcookie = null;
        try {
            if (obj.meshServer
                && typeof obj.meshServer.encodeCookie === 'function'
                && obj.meshServer.loginCookieEncryptionKey) {
                rcookie = obj.meshServer.encodeCookie(
                    { ruserid: actor },
                    obj.meshServer.loginCookieEncryptionKey
                );
            }
        } catch (e) {
            console.log('[remoraTerminalBridge] encodeCookie failed:', e.message);
        }
        if (!rcookie) {
            return replyError(session, command, 'rcookie_encode_failed');
        }

        var sessionId = newSessionId();
        // Browser-side relay URL. `browser=1` flags this as the user end of a
        // tunnel pair; auth comes from the same-origin session cookie. The
        // agent end is opened only after the caller dispatches the tunnel msg
        // built below into control.ashx.
        var relayUrl = '/meshrelay.ashx?browser=1&p=' + protocol
            + '&nodeid=' + encodeURIComponent(nodeId)
            + '&id=' + sessionId;

        // Tunnel msg `value` the FRONTEND/transport must dispatch via
        // control.ashx: `{action:'msg',type:'tunnel',nodeid,value,usage:1}`.
        // Mesh forwards it to the agent, which then opens its meshrelay side
        // with `rauth=<rcookie>` to authenticate. Format matches meshctrl.js
        // :2150 and the working terminal HAR (nodeid is NOT URL-encoded in
        // the value string — agent parses it as a literal substring).
        var agentTunnelValue = '*/meshrelay.ashx?p=' + protocol
            + '&nodeid=' + nodeId
            + '&id=' + sessionId
            + '&rauth=' + rcookie;

        dispatchAudit(actor, {
            msg: 'Terminal session opened',
            nodeid: nodeId,
            shell: shell,
            context: context,
            protocol: protocol,
            actor: actor,
            sessionId: sessionId,
            status: 'success',
            authorization: 'native-user-context'
        });

        reply(session, command, {
            sessionId: sessionId,
            relayUrl: relayUrl,
            protocol: protocol,
            agentTunnel: {
                nodeId: nodeId,
                value: agentTunnelValue
            }
        });
    };

    return obj;
};
